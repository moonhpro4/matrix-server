// Deleting an account for good: everything it owns, its chats and files, and its
// place in other people's contact lists. Used by the account's owner and the admin.
const crypto = require("crypto");
const express = require("express");
const kvdb = require("./kvdb");

const OFFICIAL = "matrix@matrix.open.app";
const FILE_ID = /\[\[(?:FILE|VOICE|GIF|STICKER):([a-f0-9]{32})\|/g;

function parseIdentity(s) {
  const t = String(s || "").trim().toLowerCase();
  const at = t.lastIndexOf("@");
  if (at < 1 || at === t.length - 1) return null;
  return { identity: t, user: t.slice(0, at), sub: t.slice(at + 1), prefix: `${t.slice(at + 1)}:${t.slice(0, at)}` };
}

// Same format as the apps: "100000.<b64 salt>.<b64 hash>", PBKDF2-SHA256, 32 bytes.
function passwordMatches(password, stored) {
  const [iter, salt, hash] = String(stored || "").split(".");
  if (!iter || !salt || !hash) return false;
  try {
    const want = Buffer.from(hash, "base64");
    const got = crypto.pbkdf2Sync(Buffer.from(String(password), "utf8"), Buffer.from(salt, "base64"), Number(iter), want.length, "sha256");
    return got.length === want.length && crypto.timingSafeEqual(got, want);
  } catch {
    return false;
  }
}

async function purgeAccount(pool, who, removeFile) {
  const { identity, sub, prefix } = who;
  let record = {};
  try { record = JSON.parse((await kvdb.get(pool, "user:" + prefix)) || "{}"); } catch {}

  // Keys like kind:<sub>:<user> and kind:<identity>, kind:<identity>:<other>, kind:<other>:<identity>.
  const r = await pool.query(
    `SELECT key FROM kv_store
     WHERE right(key, length($1) + 1) = ':' || $1
        OR right(key, length($2) + 1) = ':' || $2
        OR strpos(key, ':' || $2 || ':') > 0`,
    [prefix, identity]
  );
  const keys = r.rows.map((row) => row.key);

  // Files sent in their chats go too.
  let files = 0;
  for (const key of keys.filter((k) => k.startsWith("messages:"))) {
    const text = (await kvdb.get(pool, key)) || "";
    for (const m of text.matchAll(FILE_ID)) {
      try { await removeFile(m[1]); files++; } catch {}
    }
  }

  if (record.email) keys.push("emaillookup:" + String(record.email).toLowerCase());
  if (keys.length) await pool.query("DELETE FROM kv_store WHERE key = ANY($1)", [keys]);

  // Out of everyone else's contact lists.
  const lists = await pool.query("SELECT key, value, zdata FROM kv_store WHERE key LIKE 'contacts:%'");
  let lists_changed = 0;
  for (const row of lists.rows) {
    let arr;
    try { arr = JSON.parse(await kvdb.decode(row)); } catch { continue; }
    if (!Array.isArray(arr) || !arr.includes(identity)) continue;
    await kvdb.put(pool, row.key, JSON.stringify(arr.filter((x) => x !== identity)));
    lists_changed++;
  }

  // A private subdomain they made, with nobody else left on it.
  try {
    const subRec = JSON.parse((await kvdb.get(pool, "subdomain:" + sub)) || "null");
    if (subRec && String(subRec.createdBy || "").toLowerCase() === identity) {
      const others = await pool.query("SELECT 1 FROM kv_store WHERE left(key, $2) = $1 LIMIT 1", [`user:${sub}:`, `user:${sub}:`.length]);
      if (!others.rows.length) await pool.query("DELETE FROM kv_store WHERE key = $1", ["subdomain:" + sub]);
    }
  } catch {}

  return { deletedKeys: keys.length, files, removedFromContactLists: lists_changed };
}

function createAccountRouter(pool, removeFile) {
  const router = express.Router();
  router.use(express.json({ limit: "10kb" }));

  const tries = new Map();
  router.post("/delete", async (req, res) => {
    const ip = req.ip || "unknown";
    const now = Date.now();
    const recent = (tries.get(ip) || []).filter((t) => now - t < 15 * 60 * 1000);
    tries.set(ip, recent);
    if (recent.length >= 10) return res.status(429).json({ error: "Too many tries. Wait 15 minutes." });
    try {
      const who = parseIdentity(req.body && req.body.identity);
      if (!who) return res.status(400).json({ error: "Invalid account." });
      if (who.identity === OFFICIAL) return res.status(400).json({ error: "The official account can't be deleted." });
      const json = await kvdb.get(pool, "user:" + who.prefix);
      if (!json) return res.status(404).json({ error: "Account not found." });
      let record = {};
      try { record = JSON.parse(json); } catch {}
      if (!passwordMatches((req.body && req.body.password) || "", record.passwordHash)) {
        recent.push(now);
        return res.status(401).json({ error: "Incorrect password." });
      }
      res.json({ ok: true, ...(await purgeAccount(pool, who, removeFile)) });
    } catch (err) {
      console.error("POST /account/delete error:", err);
      res.status(500).json({ error: err.message });
    }
  });

  return router;
}

module.exports = { createAccountRouter, purgeAccount, parseIdentity, passwordMatches, OFFICIAL };
