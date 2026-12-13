# Matrix Server

An open-source, free, unlimited key-value backend server.

It was originally built to power [Matrix Messenger](https://github.com/moonhpro4/matrix-messenger), but it's intentionally generic — there's nothing messenger-specific about it. Fork it, deploy your own copy, and build whatever you want on top: another messenger, a cloud storage service, a notes app, anything that needs simple persistent key-value storage.

## Live status

The running backend exposes a live status page at **`/rryyt`** — shows whether the database is connected, how many keys are stored, and uptime.

## API

```
GET    /kv/:key    -> 200 with the raw value, or 404 if not found
PUT    /kv/:key    -> stores the request body as the value for that key
DELETE /kv/:key    -> deletes the key
GET    /rryyt      -> live status page
GET    /           -> basic info
```

No authentication, no rate limits, no cost — that's the point. Use it for anything.

## Running your own copy

1. Clone this repo
2. Deploy to [Railway](https://railway.app) (or anywhere that runs Node.js)
3. Add a Postgres database and link it — Railway sets `DATABASE_URL` automatically
4. `npm install && npm start`

## Tech stack

- Node.js + Express
- PostgreSQL for storage

## License

MIT — do anything you want with it.

## Files (up to 2 GB): send, deliver, forget

Files are not hosted. The sender uploads to this server's own disk in chunks,
the recipient's app downloads the file straight away and confirms, and the
server deletes its copy. The file then only exists on the two phones. Nothing
goes to the database except a small metadata row while the file is in transit.

| Step | Request | Result |
|------|---------|--------|
| 1 | `POST /files/init` `{"filename","mimetype","size"}` | `{fileId, chunkSize, maxBytes}` |
| 2 | `PUT /files/:id/chunk?offset=N` raw bytes, repeat | `{received, size}` (`GET /files/:id/status` to resume) |
| 3 | `POST /files/:id/complete` | checks the size, marks it ready |
| 4 | `GET /files/:id/download` | the bytes (Range supported) |
| 5 | `POST /files/:id/ack` | recipient has it, server deletes it |

`DELETE /files/:id` cancels. Files nobody downloads are deleted after
`FILE_TTL_HOURS`. On a free host the disk is wiped on redeploy, so files still
waiting are lost and the app asks the sender to resend.

Chat messages should only store `{fileId, filename, mimetype, size}`, not the file.
`/kv` values are capped at `KV_BODY_LIMIT` (default 50 MB) because they are held in RAM.
A `/kv` write that fails because the database is full returns `507`.

## Deploy on Render (free)

1. Create a Postgres database. Free Render Postgres expires after 30 days, so a
   permanent free database such as Neon or Supabase is a better fit. Copy its
   connection string.
2. Render dashboard -> New -> Blueprint -> select this repo. Fill in the prompted
   variables (see `render.yaml`).
3. Open `https://<your-service>.onrender.com/rryyt` - `dbConnected` and
   `fileStorageConfigured` should both be `true`.

### Environment variables

| Name | Purpose |
|------|---------|
| `DATABASE_URL` | Postgres connection string |
| `DB_SSL` | `true` to use SSL to the database (Neon/Supabase), otherwise off |
| `GMAIL_APP_PASSWORD` | Gmail app password for login-link emails (sent from `GMAIL_USER`) |
| `GMAIL_USER` | sending Gmail address, default `moonhpro4@gmail.com` |
| `MAX_FILE_BYTES` | default 2147483648 (2 GB) |
| `FILE_CHUNK_BYTES` | upload chunk size, default 8 MB |
| `FILE_TTL_HOURS` | delete files nobody downloaded after this, default 168 (7 days) |
| `FILE_DIR` | where files wait for pickup, default the system temp folder |
| `FILE_INIT_LIMIT_PER_HOUR` | per-IP upload limit, default 60 |
| `KV_BODY_LIMIT` | max size of a `/kv` value, default `50mb` |
