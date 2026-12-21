// A daily backup of the whole database (accounts, messages, everything in kv_store) to the
// cloud. It goes to the biggest bucket first (CloudShare) and falls back to the next one
// (Backblaze) if that fails. One fixed name is used, so each day's backup replaces the last.
//
// If BACKUP_KEY (64 hex chars = 32 bytes) is set, the backup is encrypted before it leaves
// the server, so the storage host only ever holds ciphertext. Keep that key somewhere safe:
// it is needed to restore, and it is not stored inside the backup.
const fs = require("fs");
const os = require("os");
const path = require("path");
const zlib = require("zlib");
const crypto = require("crypto");
const s3 = require("./s3store");

// Fixed id → every new backup overwrites the previous one.
const BACKUP_ID = "backup/matrix-db-latest.json.gz";
const MAGIC = Buffer.from("MMB1");

function encrypt(buf) {
  const hex = process.env.BACKUP_KEY;
  if (!hex) return buf; // plaintext (gzip only) if no key is set
  const key = Buffer.from(hex, "hex");
  if (key.length !== 32) throw new Error("BACKUP_KEY must be 64 hex characters (32 bytes)");
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", key, iv);
  const enc = Buffer.concat([c.update(buf), c.final()]);
  return Buffer.concat([MAGIC, iv, c.getAuthTag(), enc]);
}

// Exported so a restore tool can undo encrypt().
function decrypt(buf) {
  if (buf.length < 4 || !buf.subarray(0, 4).equals(MAGIC)) return buf; // plaintext
  const hex = process.env.BACKUP_KEY;
  if (!hex) throw new Error("This backup is encrypted but BACKUP_KEY is not set");
  const key = Buffer.from(hex, "hex");
  const iv = buf.subarray(4, 16);
  const tag = buf.subarray(16, 32);
  const d = crypto.createDecipheriv("aes-256-gcm", key, iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(buf.subarray(32)), d.final()]);
}

async function makeBackup(pool) {
  const r = await pool.query("SELECT key, value, zdata, updated_at FROM kv_store");
  const rows = r.rows.map((row) => ({
    k: row.key,
    v: row.zdata ? null : row.value,
    z: row.zdata ? row.zdata.toString("base64") : null,
    u: row.updated_at,
  }));
  const json = JSON.stringify({ at: new Date().toISOString(), count: rows.length, rows });
  const payload = encrypt(zlib.gzipSync(Buffer.from(json)));

  const tmp = path.join(os.tmpdir(), "matrix-backup.bin");
  fs.writeFileSync(tmp, payload);
  try {
    // Biggest bucket first (CloudShare's 100 TB), then the fallback (Backblaze).
    const order = [...s3.stores].sort((a, b) => b.limitBytes - a.limitBytes);
    let where = null;
    for (const b of order) {
      try {
        await s3.put(b.name, BACKUP_ID, tmp, "application/octet-stream");
        where = b.name;
        break;
      } catch (e) {
        console.error(`Backup upload to bucket ${b.name} failed:`, e.name || e.message);
      }
    }
    if (!where) throw new Error("every bucket failed");
    return { bucket: where, bytes: payload.length, count: rows.length, encrypted: !!process.env.BACKUP_KEY };
  } finally {
    fs.rmSync(tmp, { force: true });
  }
}

// Fetch and undo the latest backup into a plain JS object. For a future restore tool.
async function readLatest() {
  const order = [...s3.stores].sort((a, b) => b.limitBytes - a.limitBytes);
  for (const b of order) {
    try {
      const out = await s3.get(b.name, BACKUP_ID);
      const chunks = [];
      for await (const c of out.body) chunks.push(c);
      const plain = zlib.gunzipSync(decrypt(Buffer.concat(chunks)));
      return JSON.parse(plain.toString());
    } catch (e) { /* try the next bucket */ }
  }
  throw new Error("no backup found in any bucket");
}

function start(pool) {
  if (!s3.enabled()) {
    console.log("Daily backup: off (no cloud bucket configured)");
    return;
  }
  const run = () => makeBackup(pool)
    .then((r) => console.log(`Daily backup: ${r.count} records, ${(r.bytes / 1024).toFixed(0)} KB, to bucket ${r.bucket}${r.encrypted ? " (encrypted)" : ""}`))
    .catch((e) => console.error("Daily backup failed:", e.message));
  setTimeout(run, 60 * 1000);            // once, a minute after start-up
  setInterval(run, 24 * 3600 * 1000);    // then every 24 hours
}

module.exports = { start, makeBackup, readLatest, decrypt };
