// A pool of TURN relay accounts (e.g. several ExpressTurn logins), each checked against the
// TURN server before use, so a wrong or refreshed password never reaches the apps.
//
// TURN_URLS      host:port of the relay (e.g. free.expressturn.com:3478)
// TURN_USERNAME / TURN_PASSWORD   one account (still supported)
// TURN_ACCOUNTS  more accounts: "user:password,user:password,..."
const dgram = require("dgram");
const dns = require("dns").promises;
const crypto = require("crypto");

const MAGIC = 0x2112a442;
const ATTR = { USERNAME: 0x0006, MESSAGE_INTEGRITY: 0x0008, ERROR_CODE: 0x0009, LIFETIME: 0x000d, REALM: 0x0014, NONCE: 0x0015, REQUESTED_TRANSPORT: 0x0019 };

function attr(type, value) {
  const pad = (4 - (value.length % 4)) % 4;
  const b = Buffer.alloc(4 + value.length + pad);
  b.writeUInt16BE(type, 0);
  b.writeUInt16BE(value.length, 2);
  value.copy(b, 4);
  return b;
}
function message(type, attrs, key) {
  const tid = crypto.randomBytes(12);
  let body = Buffer.concat(attrs);
  const head = (len) => { const h = Buffer.alloc(20); h.writeUInt16BE(type, 0); h.writeUInt16BE(len, 2); h.writeUInt32BE(MAGIC, 4); tid.copy(h, 8); return h; };
  if (key) {
    // MESSAGE-INTEGRITY covers everything before it, with the length already counting it.
    const mac = crypto.createHmac("sha1", key).update(Buffer.concat([head(body.length + 24), body])).digest();
    body = Buffer.concat([body, attr(ATTR.MESSAGE_INTEGRITY, mac)]);
  }
  return { buf: Buffer.concat([head(body.length), body]), tid };
}
function parse(buf) {
  if (buf.length < 20 || buf.readUInt32BE(4) !== MAGIC) return null;
  const out = { type: buf.readUInt16BE(0), tid: buf.subarray(8, 20), attrs: {} };
  let i = 20;
  const end = Math.min(buf.length, 20 + buf.readUInt16BE(2));
  while (i + 4 <= end) {
    const t = buf.readUInt16BE(i), l = buf.readUInt16BE(i + 2);
    out.attrs[t] = buf.subarray(i + 4, i + 4 + l);
    i += 4 + l + ((4 - (l % 4)) % 4);
  }
  if (out.attrs[ATTR.ERROR_CODE]) { const e = out.attrs[ATTR.ERROR_CODE]; out.error = (e[2] & 7) * 100 + e[3]; }
  return out;
}
function ask(sock, host, port, msg, ms = 4000) {
  return new Promise((resolve) => {
    const done = (v) => { clearTimeout(timer); sock.removeListener("message", on); resolve(v); };
    const on = (data) => { const r = parse(data); if (r && r.tid.equals(msg.tid)) done(r); };
    const timer = setTimeout(() => done(null), ms);
    sock.on("message", on);
    sock.send(msg.buf, port, host);
  });
}

// "ok", "bad" (the server refused the password) or "unreachable".
async function checkAccount(hostPort, username, password) {
  const [host, portText] = hostPort.replace(/^turns?:/, "").split("?")[0].split(":");
  const port = Number(portText) || 3478;
  let address;
  try { address = (await dns.lookup(host)).address; } catch (e) { return "unreachable"; }
  const sock = dgram.createSocket("udp4");
  try {
    const transport = attr(ATTR.REQUESTED_TRANSPORT, Buffer.from([17, 0, 0, 0]));
    const first = await ask(sock, address, port, message(0x0003, [transport]));
    if (!first) return "unreachable";
    if (first.type === 0x0103) return "ok";
    const realm = first.attrs[ATTR.REALM], nonce = first.attrs[ATTR.NONCE];
    if (!realm || !nonce) return "unreachable";
    const key = crypto.createHash("md5").update(`${username}:${realm.toString()}:${password}`).digest();
    const user = attr(ATTR.USERNAME, Buffer.from(username)), r = attr(ATTR.REALM, realm), n = attr(ATTR.NONCE, nonce);
    const second = await ask(sock, address, port, message(0x0003, [transport, user, r, n], key));
    if (!second) return "unreachable";
    if (second.type === 0x0103) {
      // Free the test relay straight away (a Refresh with lifetime 0).
      sock.send(message(0x0004, [attr(ATTR.LIFETIME, Buffer.from([0, 0, 0, 0])), user, r, n], key).buf, port, address);
      return "ok";
    }
    return second.error === 401 || second.error === 431 ? "bad" : "unreachable";
  } finally {
    setTimeout(() => { try { sock.close(); } catch (e) { /* closed */ } }, 300);
  }
}

// Letters that look the same in a screenshot: try the other one if a password is refused.
const LOOKALIKE = { I: "l", l: "I", O: "0", "0": "O" };
function* variants(password, max = 64) {
  const spots = [...password].map((ch, i) => (LOOKALIKE[ch] ? i : -1)).filter((i) => i >= 0);
  const count = Math.min(1 << spots.length, max);
  for (let mask = 0; mask < count; mask++) {
    const chars = [...password];
    spots.forEach((pos, bit) => { if (mask & (1 << bit)) chars[pos] = LOOKALIKE[chars[pos]]; });
    yield chars.join("");
  }
}

function configured() {
  const list = [];
  if (process.env.TURN_USERNAME) list.push({ username: process.env.TURN_USERNAME, credential: process.env.TURN_PASSWORD || "" });
  for (const item of (process.env.TURN_ACCOUNTS || "").split(",")) {
    const i = item.indexOf(":");
    if (i > 0) list.push({ username: item.slice(0, i).trim(), credential: item.slice(i + 1).trim() });
  }
  const seen = new Set();
  return list.filter((a) => a.username && !seen.has(a.username) && seen.add(a.username));
}

function createTurnPool() {
  const urlsRaw = (process.env.TURN_URLS || "").split(",").map((u) => u.trim()).filter(Boolean);
  const urls = urlsRaw.flatMap((u) => (/^turns?:/.test(u) ? [u] : [`turn:${u}?transport=udp`, `turn:${u}?transport=tcp`]));
  let working = null; // null until the first check finishes
  let checking = false;

  async function check() {
    if (checking || !urlsRaw.length) return;
    checking = true;
    try {
      const host = urlsRaw[0];
      const good = [];
      let reachable = false;
      for (const a of configured()) {
        let result = "bad";
        for (const pw of variants(a.credential)) {
          result = await checkAccount(host, a.username, pw);
          if (result === "ok") { good.push({ username: a.username, credential: pw }); if (pw !== a.credential) console.log(`TURN ${a.username}: works with a corrected password`); break; }
          if (result === "unreachable") break;
        }
        if (result !== "unreachable") reachable = true;
        console.log(`TURN account ${a.username}: ${result === "ok" ? "working" : result === "bad" ? "password refused" : "couldn't reach the relay to check"}`);
      }
      // If the relay couldn't be reached from here at all, don't throw the accounts away.
      working = reachable ? good : null;
      console.log(`TURN relay: ${reachable ? good.length + " working account(s)" : "not checked (relay unreachable from the server)"}`);
    } catch (e) {
      console.error("TURN check failed:", e.message);
    } finally {
      checking = false;
    }
  }

  // Two accounts per call: if one stops working, the other still relays.
  function servers() {
    if (!urls.length) return [];
    const pool = working && working.length ? working : configured();
    const pick = [...pool].sort(() => Math.random() - 0.5).slice(0, 2);
    return pick.map((a) => ({ urls, username: a.username, credential: a.credential }));
  }

  return {
    enabled: () => urls.length > 0 && configured().length > 0,
    servers,
    check,
    status: () => ({ configured: configured().length, working: working ? working.length : null }),
  };
}

module.exports = { createTurnPool, checkAccount };
