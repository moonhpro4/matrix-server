// Push notifications through Firebase Cloud Messaging. Only a tiny "wake up" signal is
// sent (who it's from, what kind); the app then fetches the real content from this server.
const crypto = require("crypto");
const express = require("express");
const kvdb = require("./kvdb");

let account = null;
try {
  if (process.env.FIREBASE_SERVICE_ACCOUNT) account = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
} catch (err) {
  console.error("FIREBASE_SERVICE_ACCOUNT isn't valid JSON:", err.message);
}
const enabled = () => !!(account && account.private_key && account.client_email && account.project_id);
const tokensKey = (identity) => "server:push:" + String(identity).toLowerCase();

// Google access token from the service account (kept for ~50 minutes).
let access = { token: null, until: 0 };
async function accessToken() {
  if (access.token && Date.now() < access.until) return access.token;
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const unsigned = b64({ alg: "RS256", typ: "JWT" }) + "." + b64({
    iss: account.client_email,
    scope: "https://www.googleapis.com/auth/firebase.messaging",
    aud: "https://oauth2.googleapis.com/token",
    iat: now,
    exp: now + 3600,
  });
  const sig = crypto.createSign("RSA-SHA256").update(unsigned).sign(account.private_key, "base64url");
  const r = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=" + unsigned + "." + sig,
  });
  const j = await r.json();
  if (!r.ok || !j.access_token) throw new Error("Google token: " + (j.error_description || j.error || r.status));
  access = { token: j.access_token, until: Date.now() + 50 * 60e3 };
  return access.token;
}

function createPush(pool, sessions) {
  const router = express.Router();
  router.use(express.json({ limit: "4kb" }));

  const getTokens = async (identity) => { try { return JSON.parse((await kvdb.get(pool, tokensKey(identity))) || "[]"); } catch { return []; } };
  const setTokens = (identity, list) => kvdb.put(pool, tokensKey(identity), JSON.stringify(list));

  // Only the account itself can have a phone woken for it.
  const own = (req, res, next) => {
    if (sessions.locked && String((req.body && req.body.identity) || "").trim().toLowerCase() !== req.who.identity) return res.status(403).json({ error: "That isn't your account." });
    next();
  };

  router.post("/register", sessions.signedIn, own, async (req, res) => {
    const identity = String((req.body && req.body.identity) || "").trim().toLowerCase();
    const token = String((req.body && req.body.token) || "").trim();
    if (!identity.includes("@") || token.length < 20 || token.length > 4096) return res.status(400).json({ error: "bad request" });
    try {
      // A phone belongs to one account at a time; keep the newest 5 phones per account.
      const list = (await getTokens(identity)).filter((t) => t !== token);
      list.push(token);
      await setTokens(identity, list.slice(-5));
      res.json({ ok: true, enabled: enabled() });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });

  router.post("/unregister", async (req, res) => {
    const identity = String((req.body && req.body.identity) || "").trim().toLowerCase();
    const token = String((req.body && req.body.token) || "");
    try { await setTokens(identity, (await getTokens(identity)).filter((t) => t !== token)); } catch {}
    res.json({ ok: true });
  });

  async function send(identity, data) {
    if (!enabled()) return;
    const tokens = await getTokens(identity);
    if (!tokens.length) return;
    const at = await accessToken();
    const dead = [];
    await Promise.all(tokens.map(async (token) => {
      const r = await fetch(`https://fcm.googleapis.com/v1/projects/${account.project_id}/messages:send`, {
        method: "POST",
        headers: { Authorization: "Bearer " + at, "Content-Type": "application/json" },
        body: JSON.stringify({ message: { token, data, android: { priority: "HIGH", ttl: { message: "3600s", "drive-reset": "86400s" }[data.type] || "60s" } } }),
      }).catch(() => null);
      if (r && !r.ok) {
        const j = await r.json().catch(() => ({}));
        const why = JSON.stringify(j);
        // Only forget a phone when Google says the app was uninstalled or the token is wrong.
        if (/UNREGISTERED|not a valid FCM registration token/i.test(why)) dead.push(token);
        else console.error("push not sent:", r.status, why.slice(0, 300));
      }
    }));
    if (dead.length) await setTokens(identity, tokens.filter((t) => !dead.includes(t)));
  }

  // Called after anything is saved: new messages and call changes wake the other person.
  const recent = new Map();
  const { parseLoose } = require("./session");
  function onSaved(key, value) {
    if (!enabled()) return;
    try {
      if (key.startsWith("messages:")) {
        const [, a, b] = key.split(":");
        const list = parseLoose(value);
        const last = Array.isArray(list) && list[list.length - 1];
        if (!last || !last.from) return;
        const from = String(last.from).toLowerCase();
        const to = from === a ? b : from === b ? a : null;
        if (!to) return;
        // One push per message (edits and repeats of the same one are skipped).
        const tag = to + "|" + (last.id || last.timestamp);
        if (recent.has(tag)) return;
        recent.set(tag, Date.now());
        if (recent.size > 2000) recent.clear();
        send(to, { type: "message", sender: from }).catch((e) => console.error("push failed:", e.message));
      } else if (key.startsWith("call:")) {
        const callee = key.slice(5);
        const flag = JSON.parse(value);
        const status = String(flag.status || "");
        const data = status === "RINGING"
          ? { type: "call", sender: String(flag.caller || "") }
          : { type: "call-end", sender: String(flag.caller || ""), missed: status === "MISSED" || (status === "ENDED" && !flag.answeredAt) ? "1" : "0" };
        const tag = callee + "|" + flag.startedAt + "|" + status;
        if (recent.has(tag)) return;
        recent.set(tag, Date.now());
        send(callee, data).catch((e) => console.error("push failed:", e.message));
      }
    } catch { /* not something we push for */ }
  }

  const driveLogin = (identity) => send(identity, { type: "drive-login" }).catch((e) => console.error("push failed:", e.message));

  const driveReset = (identity) => send(identity, { type: "drive-reset" }).catch((e) => console.error("push failed:", e.message));

  return { router, onSaved, driveLogin, driveReset, enabled };
}

module.exports = { createPush };
