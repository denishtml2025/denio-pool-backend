require("dotenv").config();

const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(helmet());
app.use(cors({
  origin: process.env.FRONTEND_ORIGIN
    ? process.env.FRONTEND_ORIGIN.split(",")
    : true
}));
app.use(express.json());
app.use(express.static(__dirname));

const db = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "true"
    ? { rejectUnauthorized: false }
    : undefined
});

const ACCESS_FEE = 10;
const ADMIN_PHONE = process.env.ADMIN_PHONE_NUMBER;
const ADMIN_PIN = process.env.ADMIN_LOGIN_PIN;
const JWT_SECRET = process.env.ADMIN_TOKEN_SECRET;

function normalizePhone(phone) {
  let p = String(phone || "").replace(/\D/g, "");

  if (p.startsWith("0")) p = "254" + p.slice(1);
  if (p.startsWith("7") || p.startsWith("1")) p = "254" + p;

  return p;
}

function isAdminPhone(phone) {
  return Boolean(ADMIN_PHONE) &&
    normalizePhone(phone) === normalizePhone(ADMIN_PHONE);
}

async function initializeDatabase() {
  await db.query(`
    CREATE TABLE IF NOT EXISTS game_access (
      phone TEXT PRIMARY KEY,
      paid BOOLEAN DEFAULT FALSE,
      transaction_reference TEXT,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS payment_intents (
      token TEXT PRIMARY KEY,
      phone TEXT NOT NULL,
      amount INTEGER NOT NULL,
      status TEXT DEFAULT 'PENDING',
      provider_reference TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
}

async function startPayment(phone, amount, reference) {
  const response = await fetch(
    "https://backend.payhero.co.ke/api/v2/payments",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization":
          "Basic " + process.env.PAYHERO_AUTH_TOKEN
      },
      body: JSON.stringify({
        amount,
        phone_number: phone,
        channel_id: Number(process.env.PAYHERO_CHANNEL_ID),
        provider: "m-pesa",
        external_reference: reference,
        callback_url: process.env.PAYHERO_CALLBACK_URL
      })
    }
  );

  const data = await response.json();

  if (!response.ok) {
    throw new Error(data.message || "Payment request failed");
  }

  return data;
}

async function checkPayHero(reference) {
  const url =
    "https://backend.payhero.co.ke/api/v2/transaction-status?reference=" +
    encodeURIComponent(reference);

  const response = await fetch(url, {
    headers: {
      "Authorization":
        "Basic " + process.env.PAYHERO_AUTH_TOKEN
    }
  });

  const data = await response.json();

  if (!response.ok) {
    throw new Error("Could not verify payment");
  }

  return data;
}

async function grantAccess(phone, reference) {
  await db.query(
    `INSERT INTO game_access
      (phone, paid, transaction_reference, updated_at)
     VALUES ($1, TRUE, $2, NOW())
     ON CONFLICT (phone)
     DO UPDATE SET
       paid = TRUE,
       transaction_reference = EXCLUDED.transaction_reference,
       updated_at = NOW()`,
    [phone, reference]
  );
}

// Admin login: phone and private PIN must both match.
app.post("/api/admin-login", async (req, res) => {
  try {
    const phone = normalizePhone(req.body.phone);
    const pin = String(req.body.pin || "");

    if (!ADMIN_PHONE || !ADMIN_PIN || !JWT_SECRET) {
      return res.status(503).json({
        error: "Admin login is not configured"
      });
    }

    if (
      !isAdminPhone(phone) ||
      pin !== ADMIN_PIN
    ) {
      return res.status(401).json({
        error: "Invalid admin login"
      });
    }

    const token = jwt.sign(
      { phone, role: "admin" },
      JWT_SECRET,
      { expiresIn: "12h" }
    );

    res.json({ success: true, token });
  } catch {
    res.status(500).json({ error: "Admin login failed" });
  }
});

// Check whether a player has permanent access.
app.get("/api/access/status", async (req, res) => {
  try {
    const phone = normalizePhone(req.query.phone);

    if (!phone) {
      return res.status(400).json({ error: "Phone required" });
    }

    if (isAdminPhone(phone)) {
      return res.json({ hasAccess: true, admin: true });
    }

    const result = await db.query(
      "SELECT paid FROM game_access WHERE phone = $1",
      [phone]
    );

    res.json({
      hasAccess: result.rows.length > 0 &&
        result.rows[0].paid === true,
      admin: false
    });
  } catch {
    res.status(500).json({ error: "Could not check access" });
  }
});

// Request the one-time KSh 10 access payment.
app.post("/api/access/pay", async (req, res) => {
  try {
    const phone = normalizePhone(req.body.phone);

    if (!/^254[17]\d{8}$/.test(phone)) {
      return res.status(400).json({
        error: "Enter a valid Kenyan phone number"
      });
    }

    if (isAdminPhone(phone)) {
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

    if (existing.rows[0]?.paid) {
      return res.json({
        success: true,
        hasAccess: true,
        message: "You already have permanent access"
      });
    }

    const token = crypto.randomUUID();

    await db.query(
      `INSERT INTO payment_intents
       (token, phone, amount, status)
       VALUES ($1, $2, $3, 'PENDING')`,
      [token, phone, ACCESS_FEE]
    );

    const result = await startPayment(
      phone,
      ACCESS_FEE,
      token
    );

    const providerReference =
      result.reference ||
      result.checkout_request_id ||
      token;

    await db.query(
      `UPDATE payment_intents
       SET provider_reference = $1
       WHERE token = $2`,
      [providerReference, token]
    );

    res.json({
      success: true,
      token,
      message: "Payment request sent. Check your phone."
    });
  } catch (error) {
    console.error("Payment error:", error.message);
    res.status(500).json({
      error: "Could not initiate payment. Try again."
    });
  }
});

// Check payment status. Access is granted only after SUCCESS.
app.get("/api/payments/:token", async (req, res) => {
  try {
    const result = await db.query(
      "SELECT * FROM payment_intents WHERE token = $1",
      [req.params.token]
    );

    const payment = result.rows[0];

    if (!payment) {
      return res.status(404).json({
        error: "Payment not found"
      });
    }

    if (payment.status !== "SUCCESS") {
      const reference =
        payment.provider_reference || payment.token;

      const provider = await checkPayHero(reference);

      if (provider.status === "SUCCESS") {
        const paidAmount = Number(
          provider.amount ?? provider.response?.Amount
        );

        const paidPhone = normalizePhone(
          provider.phone_number ??
          provider.response?.Source ??
          payment.phone
        );

        if (
          paidAmount === ACCESS_FEE &&
          paidPhone === payment.phone
        ) {
          await db.query(
            `UPDATE payment_intents
             SET status = 'SUCCESS'
             WHERE token = $1`,
            [payment.token]
          );

          await grantAccess(payment.phone, payment.token);
          payment.status = "SUCCESS";
        }
      } else if (provider.status === "FAILED") {
        await db.query(
          `UPDATE payment_intents
           SET status = 'FAILED'
           WHERE token = $1`,
          [payment.token]
        );

        payment.status = "FAILED";
      }
    }

    res.json({
      status: payment.status,
      hasAccess: payment.status === "SUCCESS"
    });
  } catch (error) {
    console.error("Verification error:", error.message);
    res.status(500).json({
      error: "Payment verification temporarily unavailable"
    });
  }
});

app.get("/api/health", (req, res) => {
  res.json({ status: "online" });
});

initializeDatabase()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`DENIO TECHNOLOGIES server running on ${PORT}`);
    });
  })
  .catch(error => {
    console.error("Database initialization failed:", error);
    process.exit(1);
  });
