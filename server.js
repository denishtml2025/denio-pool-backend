
require("dotenv").config();

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const app = express();
const PORT = process.env.PORT || 3000;

const ACCESS_FEE = 10;
const PAYHERO_URL = "https://backend.payhero.co.ke/api/v2";

const ADMIN_PHONE = process.env.ADMIN_PHONE_NUMBER;
const ADMIN_PIN = process.env.ADMIN_LOGIN_PIN;
const JWT_SECRET = process.env.ADMIN_TOKEN_SECRET;
const PAYHERO_AUTH_TOKEN = process.env.PAYHERO_AUTH_TOKEN;
const PAYHERO_CHANNEL_ID = Number(process.env.PAYHERO_CHANNEL_ID);

const allowedOrigins = (process.env.FRONTEND_ORIGIN || "")
  .split(",")
  .map(origin => origin.trim())
  .filter(Boolean);

app.use(helmet());

app.use(cors({
  origin(origin, callback) {
    // Permit server-to-server requests with no browser Origin.
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }
    return callback(new Error("Origin not allowed by CORS"));
  }
}));

app.use(express.json({ limit: "100kb" }));

const db = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "true"
    ? { rejectUnauthorized: false }
    : undefined
});

// ---------------- CONFIGURATION CHECK ----------------

function validateConfiguration() {
  const required = [
    "DATABASE_URL",
    "PAYHERO_AUTH_TOKEN",
    "PAYHERO_CHANNEL_ID",
    "PAYHERO_CALLBACK_URL",
    "FRONTEND_ORIGIN",
    "ADMIN_PHONE_NUMBER",
    "ADMIN_LOGIN_PIN",
    "ADMIN_TOKEN_SECRET"
  ];

  const missing = required.filter(key => !process.env[key]);

  if (missing.length) {
    throw new Error(
      "Missing environment variables: " + missing.join(", ")
    );
  }

  if (!Number.isInteger(PAYHERO_CHANNEL_ID) || PAYHERO_CHANNEL_ID <= 0) {
    throw new Error("PAYHERO_CHANNEL_ID must be a valid positive number");
  }

  if (JWT_SECRET.length < 32) {
    throw new Error("ADMIN_TOKEN_SECRET must be at least 32 characters");
  }

  if (!process.env.PAYHERO_CALLBACK_URL.startsWith("https://")) {
    throw new Error("PAYHERO_CALLBACK_URL must use HTTPS");
  }
}

// ---------------- PHONE NUMBER ----------------

function normalizePhone(phone) {
  let value = String(phone || "").replace(/\D/g, "");

  if (value.startsWith("0")) {
    value = "254" + value.slice(1);
  } else if (value.startsWith("7") || value.startsWith("1")) {
    value = "254" + value;
  }

  return value;
}

function validKenyanPhone(phone) {
  return /^254[17]\d{8}$/.test(phone);
}

function isAdminPhone(phone) {
  return Boolean(ADMIN_PHONE) &&
    normalizePhone(phone) === normalizePhone(ADMIN_PHONE);
}

// ---------------- DATABASE ----------------

async function initializeDatabase() {
  await db.query(`
    CREATE TABLE IF NOT EXISTS game_access (
      phone TEXT PRIMARY KEY,
      paid BOOLEAN NOT NULL DEFAULT FALSE,
      transaction_reference TEXT UNIQUE,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS payment_intents (
      token TEXT PRIMARY KEY,
      phone TEXT NOT NULL,
      amount INTEGER NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING',
      provider_reference TEXT UNIQUE,
      mpesa_reference TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
}

// ---------------- ADMIN AUTHENTICATION ----------------

function getAdminFromRequest(req) {
  const header = req.headers.authorization || "";

  if (!header.startsWith("Bearer ")) {
    return null;
  }

  try {
    const decoded = jwt.verify(header.slice(7), JWT_SECRET);

    if (
      decoded.role !== "admin" ||
      !isAdminPhone(decoded.phone)
    ) {
      return null;
    }

    return decoded;
  } catch {
    return null;
  }
}

app.post("/api/admin-login", async (req, res) => {
  try {
    const phone = normalizePhone(req.body.phone);
    const pin = String(req.body.pin || "");

    if (!validKenyanPhone(phone) || !ADMIN_PIN || !JWT_SECRET) {
      return res.status(503).json({
        error: "Admin login is not configured correctly"
      });
    }

    if (!isAdminPhone(phone) || pin !== ADMIN_PIN) {
      return res.status(401).json({
        error: "Invalid admin phone number or PIN"
      });
    }

    const token = jwt.sign(
      {
        phone,
        role: "admin"
      },
      JWT_SECRET,
      { expiresIn: "12h" }
    );

    return res.json({
      success: true,
      token,
      expiresIn: "12h"
    });
  } catch (error) {
    console.error("Admin login error:", error.message);
    return res.status(500).json({
      error: "Admin login failed"
    });
  }
});

// ---------------- PAYHERO REQUESTS ----------------

async function startPayment(phone, amount, externalReference) {
  const response = await fetch(`${PAYHERO_URL}/payments`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "Authorization": `Basic ${PAYHERO_AUTH_TOKEN}`
    },
    body: JSON.stringify({
      amount,
      phone_number: phone,
      channel_id: PAYHERO_CHANNEL_ID,
      provider: "m-pesa",
      external_reference: externalReference,
      callback_url: process.env.PAYHERO_CALLBACK_URL
    })
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok || data.success === false) {
    throw new Error(
      data.message || data.error_message || "PayHero payment request failed"
    );
  }

  if (!data.reference) {
    throw new Error("PayHero did not return a payment reference");
  }

  return data;
}

async function checkPayHero(reference) {
  const url =
    `${PAYHERO_URL}/transaction-status?reference=` +
    encodeURIComponent(reference);

  const response = await fetch(url, {
    headers: {
      "Authorization": `Basic ${PAYHERO_AUTH_TOKEN}`
    }
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(
      data.error_message || "Could not verify payment with PayHero"
    );
  }

  return data;
}

// ---------------- GRANT PERMANENT ACCESS ----------------

async function grantAccess(phone, transactionReference) {
  const client = await db.connect();

  try {
    await client.query("BEGIN");

    await client.query(
      `INSERT INTO game_access
        (phone, paid, transaction_reference, updated_at)
       VALUES ($1, TRUE, $2, NOW())
       ON CONFLICT (phone)
       DO UPDATE SET
         paid = TRUE,
         transaction_reference = EXCLUDED.transaction_reference,
         updated_at = NOW()`,
      [phone, transactionReference]
    );

    await client.query(
      `UPDATE payment_intents
       SET status = 'SUCCESS', updated_at = NOW()
       WHERE token = $1`,
      [transactionReference]
    );

    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}

// ---------------- VERIFY A PAYMENT ----------------

async function verifyAndGrantPayment(token, reference) {
  const result = await db.query(
    "SELECT * FROM payment_intents WHERE token = $1",
    [token]
  );

  const payment = result.rows[0];

  if (!payment) {
    throw new Error("Payment intent not found");
  }

  if (payment.status === "SUCCESS") {
    return true;
  }

  const provider = await checkPayHero(reference);

  // QUEUED and every other non-success status do not grant access.
  if (provider.status !== "SUCCESS") {
    if (provider.status === "FAILED") {
      await db.query(
        `UPDATE payment_intents
         SET status = 'FAILED', updated_at = NOW()
         WHERE token = $1 AND status <> 'SUCCESS'`,
        [token]
      );
    }

    return false;
  }

  const paidAmount = Number(provider.amount);
  const paidPhone = normalizePhone(provider.phone_number);
  const externalReference = String(provider.external_reference || "");

  // All checks must pass. Never use the customer's submitted phone
  // as a substitute for PayHero's verified transaction phone.
  if (
    paidAmount !== payment.amount ||
    paidAmount !== ACCESS_FEE ||
    paidPhone !== payment.phone ||
    externalReference !== payment.token
  ) {
    console.error("Payment verification mismatch", {
      token,
      amountMatches: paidAmount === payment.amount,
      phoneMatches: paidPhone === payment.phone,
      referenceMatches: externalReference === payment.token
    });

    throw new Error("Payment details did not match the pending order");
  }

  await grantAccess(payment.phone, payment.token);
  return true;
}

// ---------------- PAYHERO CALLBACK ----------------

// PayHero callback is not trusted by itself.
// The transaction is checked again directly with PayHero before access.
app.post("/api/payhero/callback", async (req, res) => {
  try {
    const callback = req.body || {};
    const details = callback.response || {};

    if (callback.status !== true) {
      return res.status(200).json({
        received: true,
        verified: false
      });
    }

    const token = String(details.User_Reference || "");
    const reference = String(details.Transaction_Reference || "");

    if (!token || !reference) {
      return res.status(400).json({
        error: "Missing payment reference"
      });
    }

    const result = await db.query(
      "SELECT token FROM payment_intents WHERE token = $1",
      [token]
    );

    if (!result.rows.length) {
      return res.status(404).json({
        error: "Payment intent not found"
      });
    }

    const verified = await verifyAndGrantPayment(token, reference);

    return res.status(200).json({
      received: true,
      verified
    });
  } catch (error) {
    console.error("PayHero callback error:", error.message);

    return res.status(500).json({
      error: "Callback verification failed"
    });
  }
});

// ---------------- CHECK GAME ACCESS ----------------

app.get("/api/access/status", async (req, res) => {
  try {
    const phone = normalizePhone(req.query.phone);

    if (!validKenyanPhone(phone)) {
      return res.status(400).json({
        error: "Enter a valid Kenyan phone number"
      });
    }

    const admin = getAdminFromRequest(req);

    // Admin exemption requires a valid admin JWT, not just the phone.
    if (admin && admin.phone === phone) {
      return res.json({
        hasAccess: true,
        admin: true
      });
    }

    const result = await db.query(
      "SELECT paid FROM game_access WHERE phone = $1",
      [phone]
    );

    return res.json({
      hasAccess: result.rows.length > 0 &&
        result.rows[0].paid === true,
      admin: false
    });
  } catch (error) {
    console.error("Access status error:", error.message);
    return res.status(500).json({
      error: "Could not check access"
    });
  }
});

// ---------------- REQUEST KSH 10 ACCESS PAYMENT ----------------

app.post("/api/access/pay", async (req, res) => {
  let token;

  try {
    const phone = normalizePhone(req.body.phone);

    if (!validKenyanPhone(phone)) {
      return res.status(400).json({
        error: "Enter a valid Kenyan phone number"
      });
    }

    const admin = getAdminFromRequest(req);

    if (admin && admin.phone === phone) {
      return res.json({
        success: true,
        hasAccess: true,
        admin: true
      });
    }

    const existing = await db.query(
      "SELECT paid FROM game_access WHERE phone = $1",
      [phone]
    );

    if (existing.rows[0]?.paid === true) {
      return res.json({
        success: true,
        hasAccess: true,
        message: "You already have permanent access"
      });
    }

    token = crypto.randomUUID();

    await db.query(
      `INSERT INTO payment_intents
        (token, phone, amount, status)
       VALUES ($1, $2, $3, 'PENDING')`,
      [token, phone, ACCESS_FEE]
    );

    const provider = await startPayment(
      phone,
      ACCESS_FEE,
      token
    );

    await db.query(
      `UPDATE payment_intents
       SET provider_reference = $1, updated_at = NOW()
       WHERE token = $2`,
      [provider.reference, token]
    );

    return res.json({
      success: true,
      token,
      paymentToken: token,
      status: provider.status || "QUEUED",
      message: "Payment prompt sent. Check your phone."
    });
  } catch (error) {
    console.error("Access payment error:", error.message);

    if (token) {
      await db.query(
        `UPDATE payment_intents
         SET status = 'FAILED', updated_at = NOW()
         WHERE token = $1 AND status = 'PENDING'`,
        [token]
      ).catch(() => {});
    }

    return res.status(500).json({
      error: "Could not initiate payment. Please try again."
    });
  }
});

// ---------------- CHECK PAYMENT STATUS ----------------

app.get("/api/payments/:token", async (req, res) => {
  try {
    const token = String(req.params.token || "");

    const result = await db.query(
      "SELECT * FROM payment_intents WHERE token = $1",
      [token]
    );

    const payment = result.rows[0];

    if (!payment) {
      return res.status(404).json({
        error: "Payment not found"
      });
    }

    if (payment.status !== "SUCCESS") {
      const reference = payment.provider_reference;

      if (reference) {
        const verified = await verifyAndGrantPayment(token, reference);

        if (verified) {
          return res.json({
            status: "SUCCESS",
            hasAccess: true
          });
        }
      }
    }

    const latest = await db.query(
      "SELECT status FROM payment_intents WHERE token = $1",
      [token]
    );

    const status = latest.rows[0]?.status || "PENDING";

    return res.json({
      status,
      hasAccess: status === "SUCCESS"
    });
  } catch (error) {
    console.error("Payment status error:", error.message);

    return res.status(500).json({
      error: "Payment verification temporarily unavailable"
    });
  }
});

// ---------------- HEALTH CHECK ----------------

app.get("/api/health", (req, res) => {
  res.json({
    service: "DENIO TECHNOLOGIES",
    status: "online"
  });
});

// ---------------- START SERVER ----------------

async function startServer() {
  try {
    validateConfiguration();
    await initializeDatabase();

    app.listen(PORT, () => {
      console.log(
        `DENIO TECHNOLOGIES backend running on port ${PORT}`
      );
    });
  } catch (error) {
    console.error("Server startup failed:", error.message);
    process.exit(1);
  }
}

startServer();
