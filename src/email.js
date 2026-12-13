/**
 * Login-link emails, sent through Gmail SMTP from the server.
 *
 * The Gmail app password lives only in this server's environment
 * (GMAIL_APP_PASSWORD), never in the app or in git, so nobody can pull it
 * out of the APK or the public repo and send mail as the account.
 *
 * POST /auth/magic-link {"email": "..."}
 *   If an account uses that email, stores a one-time token under
 *   "magiclink:<token>" and emails the login link to that address.
 *   Always answers {ok:true}, so it can't be used to discover accounts.
 */

const crypto = require("crypto");
const express = require("express");
const nodemailer = require("nodemailer");

const GMAIL_USER = process.env.GMAIL_USER || "moonhpro4@gmail.com";
const FROM_NAME = process.env.EMAIL_FROM_NAME || "Matrix";
const LINK_PREFIX = process.env.MAGIC_LINK_PREFIX || "myapp://verify?token=";
const EXPIRY_MINUTES = Number(process.env.MAGIC_LINK_EXPIRY_MINUTES || 20);
const PER_HOUR = Number(process.env.MAGIC_LINK_LIMIT_PER_HOUR || 5);

function emailConfigured() {
  return Boolean(process.env.GMAIL_APP_PASSWORD);
}

let transport = null;
function mailer() {
  if (!transport) {
    transport = nodemailer.createTransport({
      host: "smtp.gmail.com",
      port: 465,
      secure: true,
      auth: {
        user: GMAIL_USER,
        // Google shows app passwords in groups of four; spaces don't matter.
        pass: String(process.env.GMAIL_APP_PASSWORD || "").replace(/\s+/g, ""),
      },
    });
  }
  return transport;
}

// Per-IP and per-address limits so this can't be used to spam inboxes.
const hits = new Map();
function limited(key) {
  const now = Date.now();
  const recent = (hits.get(key) || []).filter((t) => now - t < 3600 * 1000);
  if (recent.length >= PER_HOUR) return true;
  recent.push(now);
  hits.set(key, recent);
  return false;
}
setInterval(() => hits.clear(), 6 * 3600 * 1000).unref();

function createEmailRouter(pool) {
  const router = express.Router();
  router.use(express.json({ limit: "4kb" }));

  router.post("/magic-link", async (req, res) => {
    const email = String((req.body && req.body.email) || "").trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 200) {
      return res.status(400).json({ error: "Enter a valid email address." });
    }
    if (!emailConfigured()) {
      return res.status(503).json({ error: "Email isn't set up on this server." });
    }
    if (limited("ip:" + req.ip) || limited("to:" + email)) {
      return res.status(429).json({ error: "Too many requests. Try again in an hour." });
    }
    try {
      const r = await pool.query("SELECT value FROM kv_store WHERE key = $1", ["emaillookup:" + email]);
      if (r.rows.length) {
        const identity = r.rows[0].value;
        const token = crypto.randomBytes(32).toString("base64url");
        const record = {
          username: identity,
          expiresAt: Math.floor(Date.now() / 1000) + EXPIRY_MINUTES * 60,
          used: false,
        };
        await pool.query(
          `INSERT INTO kv_store (key, value, updated_at) VALUES ($1, $2, now())
           ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
          ["magiclink:" + token, JSON.stringify(record)]
        );
        const link = LINK_PREFIX + encodeURIComponent(token);
        await mailer().sendMail({
          from: `"${FROM_NAME}" <${GMAIL_USER}>`,
          to: email,
          subject: "Your Matrix login link",
          text:
            `Click the link below to log in. This link expires in ${EXPIRY_MINUTES} minutes and can only be used once.\n\n` +
            `${link}\n\nIf you didn't request this, you can ignore this email.\n`,
        });
      }
      res.status(200).json({ ok: true });
    } catch (err) {
      console.error("POST /auth/magic-link error:", err.message);
      res.status(500).json({ error: "Couldn't send the email right now." });
    }
  });

  return router;
}

module.exports = { createEmailRouter, emailConfigured };
