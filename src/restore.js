// Restore the latest cloud backup into the database.
//
// Run it on the server (e.g. Render → your service → Shell):
//   npm run restore                      # dry run: just shows what the backup holds
//   CONFIRM=RESTORE npm run restore      # merge the backup into the database (upsert every row)
//   CONFIRM=RESTORE WIPE=true npm run restore   # clear the database first, then load the backup
//
// It uses the same DATABASE_URL and BACKUP_KEY the server already has, so no extra setup.
const { Pool } = require("pg");
const backup = require("./backup");

function cleanDatabaseUrl(u) { return (u || "").trim().replace(/^"|"$/g, ""); }

const DATABASE_URL = cleanDatabaseUrl(process.env.DATABASE_URL);
const useSsl =
  process.env.DB_SSL === "true" ||
  (process.env.DB_SSL !== "false" && /neon\.tech|supabase|sslmode=require/i.test(String(process.env.DATABASE_URL)));

(async () => {
  const pool = new Pool({
    connectionString: DATABASE_URL,
    connectionTimeoutMillis: 15000,
    ssl: useSsl ? { rejectUnauthorized: false } : false,
  });
  try {
    console.log("Fetching the latest backup from the cloud…");
    const data = await backup.readLatest();
    console.log(`Backup was taken at ${data.at} and holds ${data.count} records.`);

    if (process.env.CONFIRM !== "RESTORE") {
      console.log("\nThis was a dry run — nothing was changed.");
      console.log("To actually restore, run:  CONFIRM=RESTORE npm run restore");
      console.log("(add WIPE=true to clear the database first).");
      return;
    }

    if (process.env.WIPE === "true") {
      console.log("Clearing the current database first…");
      await pool.query("DELETE FROM kv_store");
    }

    let n = 0;
    for (const r of data.rows) {
      // Compressed rows keep their bytes in zdata; value is an empty string (it is NOT NULL).
      const zdata = r.z ? Buffer.from(r.z, "base64") : null;
      const value = r.v != null ? r.v : "";
      await pool.query(
        `INSERT INTO kv_store (key, value, zdata, updated_at)
         VALUES ($1, $2, $3, COALESCE($4::timestamptz, now()))
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, zdata = EXCLUDED.zdata, updated_at = EXCLUDED.updated_at`,
        [r.k, value, zdata, r.u || null]
      );
      if (++n % 500 === 0) console.log(`  …${n} records`);
    }
    console.log(`\nDone. Restored ${n} records into the database.`);
  } catch (e) {
    console.error("Restore failed:", e.message);
    process.exitCode = 1;
  } finally {
    await pool.end().catch(() => {});
  }
})();
