// Matrix Meet: group video meetings by link. The server only introduces people and
// passes messages between them (video goes directly between devices, WebRTC mesh).
const crypto = require("crypto");
const express = require("express");
const { WebSocketServer } = require("ws");
const kvdb = require("./kvdb");

const MAX_PEOPLE = Number(process.env.MEET_MAX_PEOPLE || 12);
const MAX_DEVICES_PER_ACCOUNT = 3;
const ROOM_DAYS = 30;
const CHAT_KEEP = 200;

const roomKey = (id) => "meet:" + id;
const newId = () => {
  // Easy to read out loud: xxx-xxxx-xxx
  const a = "abcdefghijkmnopqrstuvwxyz";
  const pick = (n) => Array.from(crypto.randomBytes(n), (b) => a[b % a.length]).join("");
  return `${pick(3)}-${pick(4)}-${pick(3)}`;
};
const ID_RE = /^[a-z]{3}-[a-z]{4}-[a-z]{3}$/;
const clean = (s, n) => String(s || "").replace(/[\u0000-\u001f]/g, "").trim().slice(0, n);

function createMeetRouter(pool) {
  const router = express.Router();
  router.use(express.json({ limit: "10kb" }));
  const live = new Map(); // id -> { info, peers: Map(peerId -> peer), chat: [] }

  async function getInfo(id) {
    if (!ID_RE.test(id)) return null;
    const j = await kvdb.get(pool, roomKey(id));
    if (!j) return null;
    try {
      const info = JSON.parse(j);
      if (Date.now() - (info.createdAt || 0) > ROOM_DAYS * 86400e3) return null;
      if (info.ended) return { ended: true };
      return info;
    } catch { return null; }
  }
  const saveInfo = (id, info) => kvdb.put(pool, roomKey(id), JSON.stringify(info));

  const made = new Map();
  router.post("/create", async (req, res) => {
    const ip = req.ip || "?";
    const recent = (made.get(ip) || []).filter((t) => Date.now() - t < 3600e3);
    if (recent.length >= 30) return res.status(429).json({ error: "Too many meetings made. Try again later." });
    recent.push(Date.now());
    made.set(ip, recent);
    try {
      let id = newId();
      while (await getInfo(id)) id = newId();
      const hostKey = crypto.randomBytes(18).toString("base64url");
      const info = {
        title: clean(req.body && req.body.title, 80) || "Matrix meeting",
        host: clean(req.body && req.body.identity, 120).toLowerCase() || null,
        hostKeyHash: crypto.createHash("sha256").update(hostKey).digest("hex"),
        screenShare: "everyone", // or "host"
        chat: true,
        createdAt: Date.now(),
      };
      await saveInfo(id, info);
      res.json({ id, hostKey, title: info.title });
    } catch (err) {
      res.status(500).json({ error: err.message });
    }
  });

  router.get("/:id", async (req, res) => {
    const info = await getInfo(String(req.params.id)).catch(() => null);
    if (!info) return res.status(404).json({ error: "This meeting link isn't valid or has ended." });
    if (info.ended) return res.status(410).json({ error: "The host ended this meeting." });
    const room = live.get(req.params.id);
    res.json({ id: req.params.id, title: info.title, people: room ? room.peers.size : 0, screenShare: info.screenShare, chat: info.chat });
  });

  // ---- live part (WebSocket on /meet/ws) ----
  const wss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });
  const send = (ws, msg) => { if (ws.readyState === 1) ws.send(JSON.stringify(msg)); };
  const publicPeer = (p) => ({ id: p.id, name: p.name, identity: p.identity, mic: p.mic, cam: p.cam, screen: p.screen, host: p.host });
  const broadcast = (room, msg, except) => { for (const p of room.peers.values()) if (p.id !== except) send(p.ws, msg); };

  wss.on("connection", (ws) => {
    let room = null;
    let me = null;
    ws.isAlive = true;
    ws.on("pong", () => { ws.isAlive = true; });

    ws.on("message", async (raw) => {
      let msg;
      try { msg = JSON.parse(raw); } catch { return; }

      if (msg.type === "join" && !me) {
        const id = String(msg.room || "");
        const info = await getInfo(id).catch(() => null);
        if (!info) return send(ws, { type: "error", error: "This meeting link isn't valid or has ended." }), ws.close();
        if (info.ended) return send(ws, { type: "error", error: "The host ended this meeting." }), ws.close();
        room = live.get(id) || { id, info, peers: new Map(), chat: [] };
        live.set(id, room);
        room.info = info;
        const identity = clean(msg.identity, 120).toLowerCase() || null;
        if (room.peers.size >= MAX_PEOPLE) return send(ws, { type: "error", error: `This meeting is full (${MAX_PEOPLE} people).` }), ws.close();
        if (identity && [...room.peers.values()].filter((p) => p.identity === identity).length >= MAX_DEVICES_PER_ACCOUNT) {
          return send(ws, { type: "error", error: `An account can join from ${MAX_DEVICES_PER_ACCOUNT} devices at most.` }), ws.close();
        }
        const isHost = !!msg.hostKey && crypto.createHash("sha256").update(String(msg.hostKey)).digest("hex") === info.hostKeyHash;
        me = {
          id: crypto.randomBytes(6).toString("hex"),
          ws,
          name: clean(msg.name, 40) || "Guest",
          identity,
          mic: !!msg.mic,
          cam: !!msg.cam,
          screen: false,
          host: isHost,
        };
        send(ws, {
          type: "welcome",
          you: me.id,
          host: isHost,
          title: info.title,
          settings: { screenShare: info.screenShare, chat: info.chat },
          peers: [...room.peers.values()].map(publicPeer),
          chat: info.chat ? room.chat : [],
        });
        room.peers.set(me.id, me);
        broadcast(room, { type: "peer-joined", peer: publicPeer(me) }, me.id);
        return;
      }
      if (!me || !room) return;

      if (msg.type === "signal") {
        const to = room.peers.get(String(msg.to));
        if (to) send(to.ws, { type: "signal", from: me.id, data: msg.data });
      } else if (msg.type === "state") {
        me.mic = !!msg.mic;
        me.cam = !!msg.cam;
        const wantsScreen = !!msg.screen;
        if (wantsScreen && room.info.screenShare === "host" && !me.host) {
          me.screen = false;
          send(ws, { type: "notice", text: "The host only lets themselves share their screen." });
        } else {
          me.screen = wantsScreen;
        }
        broadcast(room, { type: "peer-state", peer: publicPeer(me) });
      } else if (msg.type === "chat") {
        if (!room.info.chat && !me.host) return send(ws, { type: "notice", text: "The host turned chat off." });
        const text = clean(msg.text, 2000);
        if (!text) return;
        const line = { from: me.id, name: me.name, text, at: Date.now() };
        room.chat.push(line);
        if (room.chat.length > CHAT_KEEP) room.chat.shift();
        broadcast(room, { type: "chat", ...line });
      } else if (msg.type === "end" && me.host) {
        // End for everyone: everyone leaves and the link stops working.
        room.info.ended = true;
        await saveInfo(room.id, room.info).catch(() => {});
        broadcast(room, { type: "ended", by: me.name });
        for (const p of room.peers.values()) { try { p.ws.close(); } catch {} }
        room.peers.clear();
        live.delete(room.id);
      } else if (msg.type === "settings" && me.host) {
        if (msg.screenShare === "everyone" || msg.screenShare === "host") room.info.screenShare = msg.screenShare;
        if (typeof msg.chat === "boolean") room.info.chat = msg.chat;
        await saveInfo(room.id, room.info).catch(() => {});
        broadcast(room, { type: "settings", settings: { screenShare: room.info.screenShare, chat: room.info.chat } });
      }
    });

    ws.on("close", () => {
      if (!me || !room) return;
      room.peers.delete(me.id);
      broadcast(room, { type: "peer-left", id: me.id });
      if (!room.peers.size) live.delete(room.id);
    });
  });

  // Drop connections that went away without saying so.
  const heartbeat = setInterval(() => {
    for (const ws of wss.clients) {
      if (!ws.isAlive) { ws.terminate(); continue; }
      ws.isAlive = false;
      try { ws.ping(); } catch {}
    }
  }, 25000);
  heartbeat.unref();

  router.attach = (server) => {
    server.on("upgrade", (req, socket, head) => {
      if (!req.url.startsWith("/meet/ws")) return socket.destroy();
      wss.handleUpgrade(req, socket, head, (ws) => wss.emit("connection", ws, req));
    });
  };
  return router;
}

module.exports = { createMeetRouter };
