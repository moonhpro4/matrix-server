// Reading and writing kv_store. Values of 1 KB or more are stored Brotli-compressed
// in the zdata column (value is then left empty); smaller ones stay as plain text.
const zlib = require("zlib");
const { promisify } = require("util");

const compress = promisify(zlib.brotliCompress);
const decompress = promisify(zlib.brotliDecompress);
const MIN_BYTES = 1024;

async function migrate(pool) {
  await pool.query("ALTER TABLE kv_store ADD COLUMN IF NOT EXISTS zdata BYTEA");
  // Already compressed: stop Postgres trying to squeeze it again.
  await pool.query("ALTER TABLE kv_store ALTER COLUMN zdata SET STORAGE EXTERNAL");
}

async function encode(value) {
  const raw = Buffer.from(value, "utf8");
  if (raw.length < MIN_BYTES) return { value, zdata: null };
  const z = await compress(raw, {
    params: {
      [zlib.constants.BROTLI_PARAM_MODE]: zlib.constants.BROTLI_MODE_TEXT,
      [zlib.constants.BROTLI_PARAM_QUALITY]: 7,
      [zlib.constants.BROTLI_PARAM_SIZE_HINT]: raw.length,
    },
  });
  // Not worth it for things that don't shrink (e.g. base64 photos barely do).
  if (z.length > raw.length * 0.9) return { value, zdata: null };
  return { value: "", zdata: z };
}

async function decode(row) {
  if (row.zdata) return (await decompress(row.zdata)).toString("utf8");
  return row.value;
}

async function get(pool, key) {
  const r = await pool.query("SELECT value, zdata FROM kv_store WHERE key = $1", [key]);
  return r.rows.length ? decode(r.rows[0]) : null;
}

async function put(pool, key, value) {
  const e = await encode(value);
  await pool.query(
    `INSERT INTO kv_store (key, value, zdata, updated_at) VALUES ($1, $2, $3, now())
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, zdata = EXCLUDED.zdata, updated_at = now()`,
    [key, e.value, e.zdata]
  );
}

// Compresses big values saved before compression existed, a few at a time.
async function compressOld(pool) {
  let done = 0;
  let after = "";
  for (;;) {
    const r = await pool.query(
      "SELECT key, value FROM kv_store WHERE key > $2 AND zdata IS NULL AND octet_length(value) >= $1 ORDER BY key LIMIT 50",
      [MIN_BYTES, after]
    );
    for (const row of r.rows) {
      const e = await encode(row.value);
      if (!e.zdata) continue;
      // Only if nobody wrote it meanwhile.
      const u = await pool.query(
        "UPDATE kv_store SET value = '', zdata = $2 WHERE key = $1 AND zdata IS NULL AND value = $3",
        [row.key, e.zdata, row.value]
      );
      done += u.rowCount;
    }
    if (r.rows.length < 50) break;
    after = r.rows[r.rows.length - 1].key;
  }
  return done;
}

module.exports = { migrate, get, put, decode, compressOld };
