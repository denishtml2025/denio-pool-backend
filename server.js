
require('dotenv').config();

const express = require('express');
const cors = require('cors');
const axios = require('axios');
const crypto = require('crypto');
const { Pool } = require('pg');

// Cyber café routes
const cyberRoutes = require('./cyber-routes');

const app = express();
const PORT = Number(process.env.PORT || 3000);

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === 'true'
    ? { rejectUnauthorized: false }
    : undefined
});

app.set('trust proxy', 1);

app.use(cors({
  origin: process.env.FRONTEND_ORIGIN ||
         process.env.CORS_ORIGIN || '*',
  methods: ['GET', 'POST'],
  allowedHeaders: ['Content-Type', 'Authorization']
}));

app.use(express.json({ limit: '100kb' }));

const GAME_ACCESS_AMOUNT = 10;
const PAYHERO_BASE = 'https://backend.payhero.co.ke/api/v2';

function normalizePhone(value) {
  let p = String(value || '').replace(/[\s-]/g, '');

  if (p.startsWith('+254')) p = p.slice(1);
  if (p.startsWith('254')) p = '0' + p.slice(3);

  if (/^7\d{8}$/.test(p) || /^1\d{8}$/.test(p)) {
    p = '0' + p;
  }

  return /^0[17]\d{8}$/.test(p) ? p : null;
}

const ADMIN_PHONE = normalizePhone(
  process.env.ADMIN_PHONE_NUMBER || ''
);

function payheroHeaders() {
  const token =
    process.env.PAYHERO_BASIC_TOKEN ||
    process.env.PAYHERO_AUTH_TOKEN;

  if (!token) {
    throw new Error('Pool game PayHero credentials are not configured.');
  }

  return {
    Authorization: `Basic ${token}`,
    'Content-Type': 'application/json'
  };
}

function safeEqual(a, b) {
  const aa = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));

  return aa.length === bb.length &&
    crypto.timingSafeEqual(aa, bb);
}

function makeAdminToken(phone) {
  const expires = Date.now() + 12 * 60 * 60 * 1000;

  const payload = Buffer.from(
    JSON.stringify({ phone, expires })
  ).toString('base64url');

  const signature = crypto
    .createHmac('sha256', process.env.ADMIN_TOKEN_SECRET)
    .update(payload)
    .digest('base64url');

  return `${payload}.${signature}`;
}

function validAdminToken(req, phone) {
  const header = req.headers.authorization || '';

  const token = header.startsWith('Bearer ')
    ? header.slice(7)
    : '';

  const parts = token.split('.');

  if (parts.length !== 2 || !process.env.ADMIN_TOKEN_SECRET) {
    return false;
  }

  const expected = crypto
    .createHmac('sha256', process.env.ADMIN_TOKEN_SECRET)
    .update(parts[0])
    .digest('base64url');

  if (!safeEqual(expected, parts[1])) return false;

  try {
    const data = JSON.parse(
      Buffer.from(parts[0], 'base64url').toString('utf8')
    );

    return data.phone === phone &&
      data.expires > Date.now() &&
      phone === ADMIN_PHONE;
  } catch {
    return false;
  }
}

// Initialize cyber route dependencies.
// These are made available to cyber-routes.js.
app.locals.cyber = {
  pool,
  axios,
  normalizePhone,
  validAdminToken,
  adminPhone: ADMIN_PHONE
};

// Mount cyber café API.
app.use('/api/cyber', cyberRoutes);

// DATABASE INITIALIZATION
async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS game_access (
      phone VARCHAR(16) PRIMARY KEY,
      paid_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      payment_reference TEXT
    );

    CREATE TABLE IF NOT EXISTS game_payments (
      id UUID PRIMARY KEY,
      external_reference VARCHAR(80) UNIQUE NOT NULL,
      phone VARCHAR(16) NOT NULL,
      customer_name VARCHAR(100),
      amount INTEGER NOT NULL,
      status VARCHAR(20) NOT NULL DEFAULT 'PENDING',
      payhero_reference TEXT,
      mpesa_receipt TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
}

async function getPaymentByToken(token) {
  const result = await pool.query(
    'SELECT * FROM game_payments WHERE id = $1 LIMIT 1',
    [token]
  );

  return result.rows[0] || null;
}

// VERIFY POOL GAME PAYMENT
async function confirmPaymentFromPayHero(payment) {
  if (!payment.payhero_reference) return payment;

  const url =
    `${PAYHERO_BASE}/transaction-status?reference=` +
    encodeURIComponent(payment.payhero_reference);

  const response = await axios.get(url, {
    headers: payheroHeaders(),
    timeout: 15000
  });

  const result = response.data || {};
  const status = String(result.status || '').toUpperCase();

  if (status === 'SUCCESS') {
    const paidPhone = normalizePhone(
      result.phone_number || result.phone || ''
    );

    const paidAmount = Number(result.amount);

    if (
      paidPhone !== payment.phone ||
      paidAmount !== payment.amount
    ) {
      throw new Error(
        'PayHero transaction details did not match the pending payment.'
      );
    }

    const client = await pool.connect();

    try {
      await client.query('BEGIN');

      await client.query(
        `UPDATE game_payments
         SET status = 'SUCCESS',
             mpesa_receipt = $2,
             updated_at = NOW()
         WHERE id = $1`,
        [
          payment.id,
          result.provider_reference ||
          result.third_party_reference ||
          result.reference ||
          null
        ]
      );

      await client.query(
        `INSERT INTO game_access (phone, payment_reference)
         VALUES ($1, $2)
         ON CONFLICT (phone) DO NOTHING`,
        [payment.phone, payment.payhero_reference]
      );

      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }

    return await getPaymentByToken(payment.id);
  }

  if (status === 'FAILED') {
    await pool.query(
      `UPDATE game_payments
       SET status = 'FAILED', updated_at = NOW()
       WHERE id = $1 AND status = 'PENDING'`,
      [payment.id]
    );
  }

  return await getPaymentByToken(payment.id);
}

// HEALTH CHECK
app.get('/health', (_req, res) => {
  res.json({
    ok: true,
    service: 'DENIO TECHNOLOGIES Backend'
  });
});

// ADMIN LOGIN
app.post('/api/admin/login', (req, res) => {
  const phone = normalizePhone(req.body.phone);
  const pin = String(req.body.pin || '');

  if (
    !ADMIN_PHONE ||
    !phone ||
    phone !== ADMIN_PHONE ||
    !process.env.ADMIN_LOGIN_PIN ||
    !safeEqual(pin, process.env.ADMIN_LOGIN_PIN)
  ) {
    return res.status(401).json({
      message: 'Admin phone number or PIN is incorrect.'
    });
  }

  if (!process.env.ADMIN_TOKEN_SECRET) {
    return res.status(500).json({
      message: 'Admin token secret is not configured.'
    });
  }

  return res.json({
    success: true,
    adminToken: makeAdminToken(phone),
    token: makeAdminToken(phone),
    hasAccess: true
  });
});

// CHECK POOL GAME ACCESS
app.get('/api/access/status', async (req, res) => {
  try {
    const phone = normalizePhone(req.query.phone);

    if (!phone) {
      return res.status(400).json({
        message: 'Enter a valid Kenyan phone number.',
        hasAccess: false
      });
    }

    if (phone === ADMIN_PHONE && validAdminToken(req, phone)) {
      return res.json({
        hasAccess: true,
        isAdmin: true
      });
    }

    const result = await pool.query(
      'SELECT 1 FROM game_access WHERE phone = $1 LIMIT 1',
      [phone]
    );

    return res.json({
      hasAccess: result.rowCount > 0,
      isAdmin: false
    });
  } catch (error) {
    console.error('Access status error:', error.message);

    return res.status(500).json({
      message: 'Could not check access.'
    });
  }
});

// POOL GAME PAYMENT
app.post('/api/access/pay', async (req, res) => {
  const phone = normalizePhone(req.body.phone);

  const name = String(
    req.body.name || 'Player'
  ).trim().slice(0, 100);

  if (!phone) {
    return res.status(400).json({
      message: 'Enter a valid Kenyan phone number.'
    });
  }

  if (phone === ADMIN_PHONE && validAdminToken(req, phone)) {
    return res.json({
      hasAccess: true,
      isAdmin: true,
      message: 'Admin access is free.'
    });
  }

  try {
    const existing = await pool.query(
      'SELECT 1 FROM game_access WHERE phone = $1 LIMIT 1',
      [phone]
    );

    if (existing.rowCount) {
      return res.json({
        hasAccess: true,
        message: 'Game access is already active.'
      });
    }

    if (!process.env.PAYHERO_CHANNEL_ID || !process.env.BASE_URL) {
      return res.status(503).json({
        message: 'Pool game payment service is not fully configured.'
      });
    }

    const id = crypto.randomUUID();
    const externalReference = `DENIO-ACCESS-${id}`;

    await pool.query(
      `INSERT INTO game_payments
       (id, external_reference, phone, customer_name, amount, status)
       VALUES ($1, $2, $3, $4, $5, 'PENDING')`,
      [
        id,
        externalReference,
        phone,
        name,
        GAME_ACCESS_AMOUNT
      ]
    );

    const callbackSecret = process.env.PAYHERO_CALLBACK_SECRET;

    if (!callbackSecret) {
      throw new Error('Pool game callback secret is not configured.');
    }

    const callbackUrl =
      `${process.env.BASE_URL.replace(/\/$/, '')}` +
      `/api/payhero/callback?key=${encodeURIComponent(callbackSecret)}`;

    let payheroResponse;

    try {
      payheroResponse = await axios.post(
        `${PAYHERO_BASE}/payments`,
        {
          amount: GAME_ACCESS_AMOUNT,
          phone_number: phone,
          channel_id: Number(process.env.PAYHERO_CHANNEL_ID),
          provider: 'm-pesa',
          external_reference: externalReference,
          customer_name: name,
          callback_url: callbackUrl
        },
        {
          headers: payheroHeaders(),
          timeout: 20000
        }
      );
    } catch (error) {
      await pool.query(
        `UPDATE game_payments
         SET status = 'FAILED', updated_at = NOW()
         WHERE id = $1`,
        [id]
      );

      const message =
        error.response?.data?.message ||
        error.response?.data?.error ||
        'Could not start M-Pesa request.';

      return res.status(502).json({ message });
    }

    const data = payheroResponse.data || {};

    if (!data.reference) {
      await pool.query(
        `UPDATE game_payments
         SET status = 'FAILED', updated_at = NOW()
         WHERE id = $1`,
        [id]
      );

      return res.status(502).json({
        message: 'PayHero did not return a payment reference.'
      });
    }

    await pool.query(
      `UPDATE game_payments
       SET payhero_reference = $2, updated_at = NOW()
       WHERE id = $1`,
      [id, data.reference]
    );

    return res.status(202).json({
      paymentToken: id,
      status: 'PENDING',
      message: 'M-Pesa request sent. Complete it on your phone.'
    });
  } catch (error) {
    console.error('Start payment error:', error.message);

    return res.status(500).json({
      message: error.message || 'Could not start payment.'
    });
  }
});

// CHECK POOL GAME PAYMENT STATUS
app.get('/api/payments/:token', async (req, res) => {
  try {
    const payment = await getPaymentByToken(req.params.token);

    if (!payment) {
      return res.status(404).json({
        message: 'Payment not found.'
      });
    }

    let updated = payment;

    if (
      payment.status === 'PENDING' &&
      payment.payhero_reference
    ) {
      try {
        updated = await confirmPaymentFromPayHero(payment);
      } catch (error) {
        console.error('PayHero status check:', error.message);
      }
    }

    return res.json({
      status: updated.status,
      amount: updated.amount
    });
  } catch (error) {
    console.error('Payment status error:', error.message);

    return res.status(500).json({
      message: 'Could not check payment status.'
    });
  }
});

// POOL GAME PAYHERO CALLBACK
app.post('/api/payhero/callback', async (req, res) => {
  try {
    if (
      !process.env.PAYHERO_CALLBACK_SECRET ||
      !safeEqual(
        req.query.key,
        process.env.PAYHERO_CALLBACK_SECRET
      )
    ) {
      return res.status(401).json({
        message: 'Unauthorized callback.'
      });
    }

    const body = req.body || {};
    const details = body.response || {};

    const externalReference =
      details.User_Reference ||
      body.external_reference ||
      body.user_reference;

    if (!externalReference) {
      return res.status(400).json({
        message: 'Missing payment reference.'
      });
    }

    const found = await pool.query(
      `SELECT * FROM game_payments
       WHERE external_reference = $1 LIMIT 1`,
      [String(externalReference)]
    );

    if (!found.rowCount) {
      return res.status(404).json({
        message: 'Payment record not found.'
      });
    }

    const payment = found.rows[0];

    if (body.status === true && payment.payhero_reference) {
      await confirmPaymentFromPayHero(payment);
    } else if (body.status === false) {
      await pool.query(
        `UPDATE game_payments
         SET status = 'FAILED', updated_at = NOW()
         WHERE id = $1 AND status = 'PENDING'`,
        [payment.id]
      );
    }

    return res.json({ received: true });
  } catch (error) {
    console.error('Pool PayHero callback error:', error.message);

    return res.status(500).json({
      message: 'Callback processing failed.'
    });
  }
});

// GENERAL ERROR HANDLER
app.use((err, _req, res, _next) => {
  console.error('Unhandled server error:', err.message);

  res.status(500).json({
    message: 'Internal server error.'
  });
});

// START BOTH SYSTEMS
async function startServer() {
  try {
    await initDb();

    // Create cyber café database tables
    if (typeof cyberRoutes.init !== 'function') {
      throw new Error(
        'cyber-routes.js does not export an init(pool) function.'
      );
    }

    await cyberRoutes.init(pool);

    app.listen(PORT, () => {
      console.log(
        `DENIO TECHNOLOGIES backend running on port ${PORT}`
      );
      console.log('Pool game API and cyber café API are mounted.');
    });
  } catch (error) {
    console.error('Backend startup failed:', error);
    process.exit(1);
  }
}

startServer();



