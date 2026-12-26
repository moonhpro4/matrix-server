// Logins and who may read or change what in /kv.
//
// Logging in gives the app a session key ("mms_..."), sent as "Authorization: Bearer". Only its
// hash is stored. A session also remembers which password it was made with, so changing the
// password (from anywhere) signs out every older session.
//
// AUTH_LOCK=on turns the rules on. Until then requests the rules would refuse are only counted
// in the log, so apps can be updated first.
const crypto = require("crypto");
const express = require("express");
const kvdb = require("./kvdb");
const { parseIdentity, passwordMatches, OFFICIAL } = require("./accounts");

const LOCKED = process.env.AUTH_LOCK === "on";
const PRESETS = ["matrix.fun", "clou.org", "msgive.xyz"];
const OFFICIAL_SUB = "matrix.open.app";
const VERIFY_PHRASE = "matrix132";
const CACHE_MS = 30 * 1000;
const sha = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");
const sessionKey = (token) => "server:session:" + sha(token);

const esc = (s) => String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"');
// The apps read this record with their own small parser, so keep the exact shape.
const userJson = (r) => `{"username":"${esc(r.username)}","subdomain":"${esc(r.subdomain)}","passwordHash":"${esc(r.passwordHash || "")}",` +
  `"email":${r.email ? `"${esc(r.email)}"` : "null"},"verified":${r.verified === true || r.verified === "true"},"createdAt":${Number(r.createdAt) || 0}}`;
// The apps write JSON by hand and leave line breaks inside messages as they are, which
// JSON.parse refuses. Read it the way they do.
function parseLoose(text) {
  if (!text) return null;
  try { return JSON.parse(text); } catch {}
  try { return JSON.parse(text.replace(/[\u0000-\u001f]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"))); } catch { return null; }
}
const encodeMessages = (list) => "[" + list.map((m) => `{"id":"${esc(m.id)}","from":"${esc(m.from)}","text":"${esc(m.text ?? "")}","timestamp":${Number(m.timestamp) || 0}` +
  `${m.edited === true || m.edited === "true" ? ',"edited":true' : ""}}`).join(",") + "]";
function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  return `100000.${salt.toString("base64")}.${crypto.pbkdf2Sync(Buffer.from(String(pw), "utf8"), salt, 100000, 32, "sha256").toString("base64")}`;
}

function createSessions(pool) {
  const json = async (key) => parseLoose(await kvdb.get(pool, key));
  const user = (prefix) => json("user:" + prefix);
  const pwTag = (u) => sha("pw:" + (u.passwordHash || "")).slice(0, 24);
  const cache = new Map(); // token hash -> { who, until }

  async function start(who, u) {
    const token = "mms_" + crypto.randomBytes(32).toString("base64url");
    await kvdb.put(pool, sessionKey(token), JSON.stringify({ identity: who.identity, pw: pwTag(u), at: Date.now() }));
    return token;
  }

  // The account a request is signed in as, or null.
  async function whoIs(req) {
    const token = String(req.headers.authorization || "").replace(/^Bearer\s+/i, "");
    if (!/^mms_[\w-]{43}$/.test(token)) return null;
    const key = sessionKey(token), hit = cache.get(key);
    if (hit && hit.until > Date.now()) return hit.who;
    const s = await json(key), who = s && parseIdentity(s.identity), u = who && (await user(who.prefix));
    const ok = u && s.pw === pwTag(u) && !(await kvdb.get(pool, "banned:" + who.prefix));
    if (!ok) { cache.delete(key); return null; }
    if (cache.size > 5000) cache.clear();
    cache.set(key, { who, until: Date.now() + CACHE_MS });
    return who;
  }

  // ---- the rules ----
  const OWN_PREFIX = new Set(["contacts", "blocked", "muted", "hidden", "settings", "backup"]);
  const OWN_IDENTITY = new Set(["ringtones", "ringtone-selected", "calldiag"]);

  // Is [who] one of the two people in the latest call to [callee]?
  async function inCall(callee, who) {
    if (callee === who.identity) return true;
    const f = await json("call:" + callee);
    return !!f && String(f.caller).toLowerCase() === who.identity;
  }

  // true, false, or "nothing": answer as if there were nothing there.
  async function allowed(who, method, key, value) {
    const i = key.indexOf(":"), kind = key.slice(0, i), rest = key.slice(i + 1);
    const read = method === "GET";
    // Without signing in: only what the login and sign-up screens need.
    if (kind === "banned" || kind === "user") return read;
    if (kind === "subdomain") return read || (method === "PUT" && !(await kvdb.get(pool, key)));
    if (!who) return false;
    const me = who.identity;
    if (OWN_PREFIX.has(kind)) return rest === who.prefix;
    if (OWN_IDENTITY.has(kind)) return rest === me;
    if (kind === "ringtone-audio") return rest.startsWith(me + ":");
    if (kind === "profile") return read || rest === who.prefix;
    if (kind === "resend") return true; // the key is the file's secret id
    if (kind === "resendreq") return method !== "DELETE" || rest === who.prefix; // see tidy() and hideSecrets()
    if (kind === "messages") {
      const people = rest.split(":");
      if (people.length !== 2 || !people.includes(me)) return false;
      return method !== "PUT" || Array.isArray(parseLoose(value)); // see tidy()
    }
    if (kind === "call") {
      if (method !== "PUT") return (await inCall(rest, who)) || "nothing";
      let f; try { f = JSON.parse(value); } catch { return false; }
      const caller = String(f.caller || "").toLowerCase();
      if (String(f.callee || "").toLowerCase() !== rest) return false;
      if (caller === me) return true;
      const now = await json(key); // the callee may answer or decline, not invent a call
      return rest === me && !!now && String(now.caller).toLowerCase() === caller;
    }
    if (kind === "call-offer") return (await inCall(rest, who)) || (method === "DELETE" && "nothing");
    if (kind === "call-answer") {
      if (rest === me) return true;
      const f = await json("call:" + me);
      return (!!f && String(f.caller).toLowerCase() === rest) || (method === "DELETE" && "nothing");
    }
    if (kind === "call-ice") { const people = rest.split(":"); return people.length === 2 && people.includes(me); }
    return false; // emaillookup, magiclink, meet, filemeta, reports, server, shared, anything new
  }

  // What someone saves in a place two people share: keep only the parts that are theirs to write.
  async function tidy(who, key, value) {
    const me = who.identity;
    if (key.startsWith("messages:")) {
      const stored = await kvdb.get(pool, key), old = stored ? parseLoose(stored) : [];
      if (!Array.isArray(old)) { console.error("unreadable chat record, saved as sent"); return value; }
      const from = (m) => String(m.from).toLowerCase(), sig = (m) => [from(m), m.timestamp, m.text].join("|");
      const byId = new Map(old.filter((m) => m.id).map((m) => [String(m.id), m])), sigs = new Set(old.map(sig));
      const keep = [];
      for (const m of parseLoose(value)) {
        const was = m && m.id && byId.get(String(m.id));
        if (was && from(was) !== me) keep.push(was); // the other person's words stay as they wrote them
        else if (m && (from(m) === me || sigs.has(sig(m)))) keep.push(m);
      }
      return encodeMessages(keep);
    }
    if (key.startsWith("resendreq:") && key.slice(10) !== who.prefix) {
      const mine = (r) => r && String(r.by).toLowerCase() === me, next = parseLoose(value), old = await json(key);
      return JSON.stringify((Array.isArray(old) ? old : []).filter((r) => !mine(r)).concat((Array.isArray(next) ? next : []).filter(mine).slice(-200)));
    }
    if (/^call:/.test(key)) {
      // A new caller must not find the previous caller's connection details.
      const was = await json(key), now = parseLoose(value);
      if (was && String(was.caller).toLowerCase() !== String(now.caller).toLowerCase()) await pool.query("DELETE FROM kv_store WHERE key = $1", ["call-offer:" + key.slice(5)]);
    }
    return value;
  }

  // Sending a message puts the sender in the other person's contacts, and the official account's
  // phrase verifies them. The server does both, since nobody may change someone else's records.
  async function afterMessage(who, key, value) {
    const other = parseIdentity(key.slice(9).split(":").find((x) => x !== who.identity) || who.identity);
    if (!other || other.identity === who.identity || !(await user(other.prefix))) return;
    const list = parseLoose(value), last = list[list.length - 1];
    if (!last || String(last.from).toLowerCase() !== who.identity) return;
    const contacts = (await json("contacts:" + other.prefix)) || [];
    if (!contacts.includes(who.identity) && !((await json("blocked:" + other.prefix)) || []).includes(who.identity)) {
      await kvdb.put(pool, "contacts:" + other.prefix, "[" + contacts.concat(who.identity).map((c) => `"${esc(c)}"`).join(",") + "]");
    }
    if (who.identity === OFFICIAL && String(last.text).trim().toLowerCase() === VERIFY_PHRASE) {
      const u = await user(other.prefix);
      await kvdb.put(pool, "user:" + other.prefix, userJson({ ...u, verified: true }));
    }
  }

  // Nobody gets to see password hashes or other people's email addresses.
  function hideSecrets(who, key, text) {
    if (who && key.startsWith("resendreq:") && key.slice(10) !== who.prefix) {
      const list = parseLoose(text);
      return JSON.stringify((Array.isArray(list) ? list : []).filter((r) => r && String(r.by).toLowerCase() === who.identity));
    }
    if (!key.startsWith("user:")) return text;
    try {
      const u = JSON.parse(text);
      return userJson({ ...u, passwordHash: "", email: who && key === "user:" + who.prefix ? u.email : null });
    } catch { return "{}"; }
  }

  const refused = new Map();
  setInterval(() => {
    if (refused.size) console.log((LOCKED ? "Refused: " : "Would refuse: ") + [...refused].map(([k, n]) => `${k} x${n}`).join(", "));
    refused.clear();
  }, 10 * 60e3).unref();
  const count = (what) => refused.set(what, (refused.get(what) || 0) + 1);

  async function guardKv(req, res, next) {
    try {
      const key = String(req.params.key), who = (req.who = await whoIs(req));
      const ok = await allowed(who, req.method, key, req.body);
      if (ok === "nothing" && (LOCKED || who)) return req.method === "GET" ? res.status(404).send("Not found") : res.status(200).send("OK");
      if (!ok) {
        count(`${req.method} ${key.split(":")[0]}${who ? "" : " (not signed in)"}`);
        if (LOCKED) return res.status(who ? 403 : 401).send(who ? "That isn't yours." : "Please log in again.");
      }
      else if (who && req.method === "PUT") req.body = await tidy(who, key, req.body);
      req.hide = LOCKED || !!who;
      next();
    } catch (e) { console.error("auth check failed:", e.message); res.status(500).send("Server error"); }
  }
  // Other routes that need someone signed in.
  async function signedIn(req, res, next) {
    try {
      req.who = await whoIs(req);
      if (!req.who) { count(`${req.method} ${req.baseUrl || req.path.split("/").slice(0, 2).join("/")} (not signed in)`); if (LOCKED) return res.status(401).json({ error: "Please log in again." }); }
      next();
    } catch (e) { res.status(500).json({ error: "Server error" }); }
  }

  // ---- logging in ----
  const router = express.Router();
  router.use(express.json({ limit: "10kb" }));
  const tries = new Map();
  const tooMany = (key, max) => { const r = (tries.get(key) || []).filter((t) => Date.now() - t < 15 * 60e3); tries.set(key, r); return r.length >= max; };
  const failed = (...keys) => keys.forEach((k) => tries.get(k).push(Date.now()));
  setInterval(() => { for (const [k, r] of tries) if (!r.some((t) => Date.now() - t < 15 * 60e3)) tries.delete(k); }, 15 * 60e3).unref();
  const route = (path, fn) => router.post(path, async (req, res) => {
    try { await fn(req.body || {}, res, req); } catch (e) { console.error("session" + path + ":", e.message); res.status(500).json({ error: "Server error. Try again." }); }
  });
  async function check(b, res, req, account = b.account) {
    const who = parseIdentity(account), a = "a:" + (who ? who.identity : ""), ip = "i:" + (req.ip || "?"), both = a + ip;
    if (tooMany(both, 10) || tooMany(ip, 40) || tooMany(a, 100)) { res.status(429).json({ error: "Too many tries. Wait 15 minutes." }); return null; }
    const u = who && (await user(who.prefix));
    if (!u || !passwordMatches(b.password || "", u.passwordHash)) { failed(both, ip, a); res.status(401).json({ error: "Incorrect username, subdomain, or password." }); return null; }
    return { who, u };
  }
  async function notBanned(who, res) {
    const ban = await kvdb.get(pool, "banned:" + who.prefix);
    if (ban === null) return true;
    let reason = ""; try { reason = JSON.parse(ban).reason || ""; } catch {}
    res.status(403).json({ error: "This account has been banned." + (reason ? " Reason: " + reason : ""), banned: true, reason });
    return false;
  }

  route("/login", async (b, res, req) => {
    const ok = await check(b, res, req);
    if (ok && (await notBanned(ok.who, res))) res.json({ identity: ok.who.identity, session: await start(ok.who, ok.u) });
  });

  route("/signup", async (b, res, req) => {
    const name = String(b.username || "").trim().toLowerCase(), sub = String(b.subdomain || "").trim().toLowerCase();
    const who = parseIdentity(name + "@" + sub), email = String(b.email || "").trim().toLowerCase(), bad = (m, s = 400) => res.status(s).json({ error: m });
    if (!who || !/^[a-z0-9._-]{1,64}$/.test(name)) return bad("Use only letters, numbers, dots, dashes and underscores.");
    if (String(b.password || "").length < 6) return bad("Password must be at least 6 characters.");
    if (email && !/^[^@\s:]+@[^@\s:]+\.[^@\s:]+$/.test(email)) return bad("That email doesn't look right.");
    if (who.identity === OFFICIAL) return bad("This username is already taken under that subdomain.", 409);
    if (!PRESETS.includes(sub) && sub !== OFFICIAL_SUB) {
      const s = await json("subdomain:" + sub);
      if (!s) return bad("That subdomain doesn't exist.");
      const creator = parseIdentity(s.createdBy);
      if (s.visibility !== "PUBLIC" && !(creator && creator.user === name)) return bad("This subdomain is private and not accepting new accounts.", 403);
    }
    const ip = "s:" + (req.ip || "?");
    if (tooMany(ip, 20)) return bad("Too many new accounts. Wait 15 minutes.", 429);
    const u = { username: name, subdomain: sub, passwordHash: hashPassword(b.password), email: email || null, verified: false, createdAt: Math.floor(Date.now() / 1000) };
    // A name someone renamed away from still has their old chats, so nobody else can have it.
    if (await kvdb.get(pool, "server:oldname:" + who.prefix)) return bad("This username is already taken under that subdomain.", 409);
    const made = await pool.query("INSERT INTO kv_store (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING", ["user:" + who.prefix, userJson(u)]);
    if (!made.rowCount) return bad("This username is already taken under that subdomain.", 409);
    failed(ip);
    // An email already used by another account keeps pointing at that account.
    if (email) await pool.query("INSERT INTO kv_store (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING", ["emaillookup:" + email, who.identity]);
    res.json({ identity: who.identity, session: await start(who, u) });
  });

  // A login link from an email, usable once.
  route("/magic", async (b, res) => {
    const key = "magiclink:" + String(b.token || ""), m = await json(key);
    const gone = m && (await pool.query("DELETE FROM kv_store WHERE key = $1", [key])).rowCount;
    const who = gone && parseIdentity(m.username), u = who && (await user(who.prefix));
    if (!u || m.used === true || m.used === "true" || Number(m.expiresAt) < Date.now() / 1000) return res.status(401).json({ error: "This link has expired or was already used. Ask for a new one." });
    if (await notBanned(who, res)) res.json({ identity: who.identity, session: await start(who, u) });
  });

  route("/password", async (b, res, req) => {
    const ok = await check(b, res, req);
    if (!ok) return;
    if (String(b.newPassword || "").length < 6) return res.status(400).json({ error: "New password must be at least 6 characters." });
    const u = { ...ok.u, passwordHash: hashPassword(b.newPassword) };
    await kvdb.put(pool, "user:" + ok.who.prefix, userJson(u));
    cache.clear(); // older sessions stop at once
    res.json({ identity: ok.who.identity, session: await start(ok.who, u) });
  });

  route("/rename", async (b, res, req) => {
    const ok = await check(b, res, req);
    if (!ok) return;
    const name = String(b.newUsername || "").trim().toLowerCase(), who = parseIdentity(name + "@" + ok.who.sub);
    if (ok.who.identity === OFFICIAL) return res.status(400).json({ error: "The official account can't be renamed." });
    if (!who || !/^[a-z0-9._-]{1,64}$/.test(name)) return res.status(400).json({ error: "Use only letters, numbers, dots, dashes and underscores." });
    const u = { ...ok.u, username: name }, was = await kvdb.get(pool, "server:oldname:" + who.prefix);
    if (was && was !== ok.who.identity) return res.status(409).json({ error: "This username is already taken under that subdomain." });
    const made = await pool.query("INSERT INTO kv_store (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING", ["user:" + who.prefix, userJson(u)]);
    if (!made.rowCount) return res.status(409).json({ error: "This username is already taken under that subdomain." });
    await kvdb.put(pool, "server:oldname:" + ok.who.prefix, who.identity);
    await pool.query("DELETE FROM kv_store WHERE key = ANY($1)", [["user:" + ok.who.prefix, "server:oldname:" + who.prefix]]);
    if (u.email) await kvdb.put(pool, "emaillookup:" + String(u.email).toLowerCase(), who.identity);
    cache.clear();
    res.json({ identity: who.identity, session: await start(who, u) });
  });

  route("/logout", async (b, res, req) => {
    const token = String(req.headers.authorization || "").replace(/^Bearer\s+/i, "");
    if (token.startsWith("mms_")) { cache.delete(sessionKey(token)); await pool.query("DELETE FROM kv_store WHERE key = $1", [sessionKey(token)]); }
    res.json({ ok: true });
  });

  route("/report", async (b, res, req) => {
    const who = await whoIs(req), about = parseIdentity(b.about);
    if (!who) return res.status(401).json({ error: "Please log in again." });
    if (!about) return res.status(400).json({ error: "Who is this about?" });
    const list = (await json("reports:all")) || [];
    list.push(JSON.stringify({ reportedBy: who.identity, reportedUser: about.identity, reason: String(b.reason || "").slice(0, 1000), timestamp: Math.floor(Date.now() / 1000) }));
    await kvdb.put(pool, "reports:all", JSON.stringify(list.slice(-2000)));
    res.json({ ok: true });
  });

  return { router, check, guardKv, signedIn, hideSecrets, afterMessage, start, whoIs, user, locked: LOCKED };
}

module.exports = { createSessions, parseLoose, hashPassword, userJson };
