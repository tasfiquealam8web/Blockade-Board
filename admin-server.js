/* Blockade Board: Dev Panel server side (admin API).
   Loaded by server.js:  const admin = require('./admin-server')({ ... });
   The SERVER is the only place that decides who is an admin. Every /api/admin request carries the
   player's Supabase access token; it is verified against Supabase and the (confirmed) e-mail must be
   in ADMIN_EMAILS.

   Env (Render > Environment):
     SUPABASE_URL, SUPABASE_ANON_KEY    required (same ones server.js already uses)
     SUPABASE_SERVICE_KEY               required for PERMANENT growth/user stats (table public.bb_users)
     ADMIN_EMAILS                       optional, comma separated. Default = the 3 developer e-mails below.
     ADMIN_USER_IDS                     optional, comma separated Supabase user ids (extra admins)
     DATA_DIR                           optional (bans are saved to DATA_DIR/bans.json; Render's free disk is wiped on restart)

   Endpoints
     public : GET  /api/health          GET /api/announcements        POST /api/presence (text/plain JSON)
     admin  : GET  /api/admin/health    /rooms    /bans    /live    /announcements
              POST /api/admin/room/reset  /room/close  /kick  /ban  /unban  /announce  /announce/clear

   CHANGES in this version (growth data safety):
     - loadU() now reads bb_users in pages of 1000 (Supabase returns max 1000 rows per request).
     - saveU() never runs until the load finished successfully (so stored history can never be
       overwritten by a half-empty in-memory copy). A failed load retries every 15 s.
     - On SIGTERM the server waits for a running save, then flushes everything that is still dirty.
     - NEW: Suggestions & Reports.  POST /api/feedback (public)  ->  Dev Panel > Suggestions & Reports.
            GET /api/admin/feedback, POST /api/admin/feedback/status (new | seen | fixed).
            Stored permanently in Supabase table public.bb_feedback (run feedback.sql), else DATA_DIR/feedback.json. */
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { monitorEventLoopDelay } = require('perf_hooks');

const DEFAULT_ADMINS = ['ffmacro79@gmail.com', 'shayon.shayonee16@gmail.com', 'tasfiquealam8@gmail.com'];

module.exports = function initAdmin(ctx) {
  const { app, io, express, rooms, leave, count, clean, verifyUser, SB_URL, SB_KEY } = ctx;
  const SBS = ctx.sb || { ok: false };
  const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
  const list = s => String(s || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
  /* the built-in developer e-mails are ALWAYS admins; ADMIN_EMAILS on Render only ADDS more (so a stale env value can no longer lock the developers out) */
  const ADMIN_EMAILS = new Set(DEFAULT_ADMINS.concat(list(process.env.ADMIN_EMAILS)));
  const ADMIN_IDS = new Set(list(process.env.ADMIN_USER_IDS));
  const SALT = process.env.IP_SALT || 'bb-salt-v1';
  const now = () => Date.now();
  const median = a => { a = a.filter(x => x > 0).sort((x, y) => x - y); return a.length ? a[Math.floor((a.length - 1) / 2)] : 0; };

  /* ---------- request counters (for Server Health) ---------- */
  const B = Array.from({ length: 60 }, () => ({ s: 0, req: 0, err: 0 }));
  function bump(err) {
    const s = Math.floor(now() / 1000), b = B[s % 60];
    if (b.s !== s) { b.s = s; b.req = 0; b.err = 0; }
    b.req++; if (err) b.err++;
  }
  const sumB = () => { const s = Math.floor(now() / 1000); let req = 0, err = 0; B.forEach(b => { if (s - b.s < 60) { req += b.req; err += b.err; } }); return { req, err }; };
  app.use((req, res, next) => { res.on('finish', () => bump(res.statusCode >= 500)); next(); });
  app.use(express.text({ type: 'text/plain', limit: '16kb' }));   /* 16kb: feedback messages in Bangla etc. + login token can exceed 4kb */

  /* ---------- helpers ---------- */
  const ipOf = req => String(req.ip || req.socket.remoteAddress || '');
  const ipHash = ip => crypto.createHash('sha1').update(SALT + ip).digest('hex').slice(0, 10);
  const socketIp = s => {
    const h = s.handshake.headers['x-forwarded-for'];
    return String((h ? String(h).split(',')[0] : s.handshake.address) || '').trim();
  };
  const rateMap = new Map();
  const rate = (key, max) => {
    const t = now(), h = rateMap.get(key);
    if (!h || h[1] < t) { rateMap.set(key, [1, t + 60000]); return false; }
    return ++h[0] > max;
  };
  setInterval(() => { const t = now(); for (const [k, v] of rateMap) if (v[1] < t) rateMap.delete(k); }, 60000).unref();

  /* ---------- admin check (server decides) ---------- */
  const adminCache = new Map(); // token -> {ok, email, exp}
  async function adminOf(req) {
    const h = String(req.headers.authorization || '');
    const tok = h.startsWith('Bearer ') ? h.slice(7).trim() : '';
    if (!tok) { req.adminWhy = 'request had no login token (sign in again)'; console.warn('[admin] 403: request had no Bearer token'); return null; }
    if (!SB_URL || !SB_KEY) { req.adminWhy = 'server has no SUPABASE_URL / SUPABASE_ANON_KEY (SB_URL=' + (SB_URL ? 'set' : 'EMPTY') + ', SB_KEY=' + (SB_KEY ? 'set' : 'EMPTY') + ')'; console.warn('[admin] 403: SB_URL / SB_KEY are empty (set SUPABASE_URL and SUPABASE_ANON_KEY on Render)'); return null; }
    if (typeof fetch !== 'function') { req.adminWhy = 'server Node version too old (no fetch)'; console.warn('[admin] 403: global fetch missing - Node 18+ is required (set NODE_VERSION=20 on Render)'); return null; }
    const c = adminCache.get(tok);
    if (c && c.exp > now()) { if (!c.ok) req.adminWhy = c.why || 'not an admin'; return c.ok ? c : null; }
    let rec = { ok: false, email: '', uid: '', exp: now() + 5 * 60 * 1000 };
    try {
      const r = await fetch(SB_URL + '/auth/v1/user', { headers: { apikey: SB_KEY, Authorization: 'Bearer ' + tok } });
      if (r.ok) {
        const u = await r.json();
        const email = String(u.email || '').toLowerCase();
        const confirmed = !!(u.email_confirmed_at || u.confirmed_at);
        rec = { ok: confirmed && (ADMIN_EMAILS.has(email) || ADMIN_IDS.has(String(u.id).toLowerCase())), email, uid: u.id, exp: now() + 5 * 60 * 1000 };
        if (!rec.ok) { rec.why = (email || '(no email)') + (confirmed ? ' is signed in but is NOT in the server admin list' : ' has NOT confirmed its e-mail in Supabase'); console.warn('[admin] 403: ' + rec.why); }
      } else { rec.exp = now() + 15 * 1000; rec.why = 'Supabase rejected the login token (HTTP ' + r.status + ') - the server SUPABASE_URL / SUPABASE_ANON_KEY are not from the same project as the game'; console.warn('[admin] 403: Supabase rejected the token (HTTP ' + r.status + ') - check SUPABASE_URL / SUPABASE_ANON_KEY belong to the same project as the game'); }
    } catch (e) { rec.exp = now() + 5 * 1000; rec.why = 'server could not reach Supabase: ' + (e && e.message); console.warn('[admin] 403: could not reach Supabase: ' + (e && e.message)); }
    adminCache.set(tok, rec);
    if (!rec.ok) req.adminWhy = rec.why || 'not an admin';
    if (adminCache.size > 500) adminCache.clear();
    return rec.ok ? rec : null;
  }
  const guard = handler => async (req, res) => {
    if (rate('adm:' + ipOf(req), 600)) return res.status(429).json({ ok: false, error: 'Too many requests' });
    const a = await adminOf(req);
    if (!a) return res.status(403).json({ ok: false, error: 'Not an admin: ' + (req.adminWhy || 'unknown reason') });
    try { await handler(req, res, a); }
    catch (e) { console.warn('[admin]', req.path, e && e.message); res.status(500).json({ ok: false, error: 'Server error' }); }
  };
  const A = (method, p, h) => app[method]('/api/admin' + p, guard(h));
  const log = (a, what) => console.log('[admin]', a.email, what);

  /* ---------- bans ---------- */
  const BAN_FILE = path.join(DATA_DIR, 'bans.json');
  let bans = {};      // key -> {name, reason, until, by, at}
  let banCount = {};  // key -> how many times banned (kept)
  try { const j = JSON.parse(fs.readFileSync(BAN_FILE, 'utf8')); bans = j.bans || {}; banCount = j.count || {}; } catch (e) {}
  const saveBans = () => { try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFile(BAN_FILE, JSON.stringify({ bans, count: banCount }), () => {}); } catch (e) {} };
  const activeBan = key => {
    const b = key && bans[key];
    if (!b) return null;
    if (b.until && b.until <= now()) { delete bans[key]; saveBans(); return null; }
    return b;
  };

  /* ---------- per-player stats (rage quits, reports) ---------- */
  const stats = new Map(); // key -> {leaves:[t], reports, chat}
  const statOf = k => { let s = stats.get(k); if (!s) { s = { leaves: [], reports: 0, chat: 0 }; stats.set(k, s); } return s; };
  const keyOfSeat = s => (s && (s.uid || (s.ip ? 'ip:' + s.ip : ''))) || '';
  setInterval(() => { const cut = now() - 864e5; for (const [k, s] of stats) { s.leaves = s.leaves.filter(t => t > cut); if (!s.leaves.length && !s.reports && !s.chat) stats.delete(k); } }, 600000).unref();

  /* ---------- hooks used by server.js ---------- */
  const hooks = {
    /* io.use(...): identify the player, refuse banned ones */
    async gate(socket, next) {
      const a = socket.handshake.auth || {};
      let uid = '';
      try { if (a.userId && a.token && await verifyUser(String(a.userId), String(a.token))) uid = String(a.userId); } catch (e) {}
      socket.data.uid = uid;
      socket.data.ip = ipHash(socketIp(socket));
      const b = activeBan(uid) || (!uid && activeBan('ip:' + socket.data.ip));
      if (b) { const err = new Error('banned'); err.data = { reason: b.reason || '', until: b.until || 0 }; return next(err); }
      next();
    },
    noteLeave(seat) { const k = keyOfSeat(seat); if (k) statOf(k).leaves.push(now()); },
    noteReport(room, role) {
      const r = rooms.get(room), s = r && r.seats[(+role || 0) - 1], k = keyOfSeat(s);
      if (k) statOf(k).reports++;
    },
    noteChatFlag(seat) { const k = keyOfSeat(seat); if (k) statOf(k).chat++; }
  };

  /* ---------- public: health, announcements, presence ---------- */
  app.get('/api/health', (req, res) => res.json({ ok: true, up: Math.round(process.uptime()), rooms: rooms.size }));

  const ann = []; // newest first
  const annActive = () => ann.filter(a => !a.cleared && (!a.exp || a.exp > now()));
  app.get('/api/announcements', (req, res) => {
    res.set('Cache-Control', 'no-store');
    res.json({ now: now(), list: annActive().map(a => ({ id: a.id, level: a.level, text: a.text, at: a.at || 0, exp: a.exp || 0 })) });
  });

  const live = new Map(); // key -> player entry
  app.post('/api/presence', (req, res) => {
    if (rate('prs:' + ipOf(req), 240)) return res.status(429).end();
    let d = req.body;
    if (typeof d === 'string') { try { d = JSON.parse(d); } catch (e) { d = null; } }
    if (!d || typeof d !== 'object') return res.status(400).end();
    const key = clean(d.k || d.sid || d.uid, 40);
    if (!key) return res.status(400).end();
    if (d.x) { live.delete(key); return res.status(204).end(); }
    try { touch(d); } catch (e) {}
    const g = Math.max(0, Math.min(1e9, Math.round(+d.g) || 0));
    const old = live.get(key);
    const jump = old && g > old.g ? g - old.g : 0;
    live.set(key, {
      id: key, uid: /^[0-9a-f-]{36}$/i.test(String(d.uid || '')) ? String(d.uid) : '', sid: clean(d.sid, 40),
      n: clean(d.n, 24), c: clean(d.c, 2).toLowerCase(), s: clean(d.s, 8), gm: clean(d.gm, 10),
      rtt: Math.max(0, Math.min(60000, Math.round(+d.rtt) || 0)), g, e: Math.max(0, Math.round(+d.e) || 0),
      up: Math.max(0, Math.round(+d.up) || 0), pt: Math.max(0, Math.round(+d.pt) || 0), pl: d.pl === 'm' ? 'm' : 'd',
      ip: ipHash(ipOf(req)), mj: jump, mjT: jump ? now() : (old ? old.mjT : 0), t: now()
    });
    if (live.size > 5000) for (const [k, v] of live) if (v.t < now() - 60000) live.delete(k);
    res.status(204).end();
  });
  const livePlayers = () => {
    const cut = now() - 45000, out = [];
    for (const [k, p] of live) {
      if (p.t < cut) { if (p.t < now() - 300000) live.delete(k); continue; }
      const so = p.sid && io.sockets.sockets.get(p.sid), code = so && so.data.room, r = code && rooms.get(code);
      out.push({ id: p.id, uid: p.uid, n: p.n, c: p.c, s: p.s, gm: p.gm, rtt: p.rtt, g: p.g, e: p.e, up: p.up, pt: p.pt, pl: p.pl, ip: p.ip,
        mj: p.mjT > now() - 60000 ? p.mj : 0, room: r ? r.code : '', rm: r ? r.mode : '' });
    }
    return out;
  };

  /* ---------- samplers: server health + players online history ---------- */
  const cores = (() => {
    try { const [q, p] = fs.readFileSync('/sys/fs/cgroup/cpu.max', 'utf8').trim().split(/\s+/); if (q !== 'max' && +q > 0 && +p > 0) return Math.max(0.1, +q / +p); } catch (e) {}
    return os.cpus().length || 1;
  })();
  const memLimitMB = (() => {
    const tryRead = f => { try { const v = fs.readFileSync(f, 'utf8').trim(); return v === 'max' ? 0 : +v; } catch (e) { return 0; } };
    const v = tryRead('/sys/fs/cgroup/memory.max') || tryRead('/sys/fs/cgroup/memory/memory.limit_in_bytes');
    return v && v < os.totalmem() * 2 ? v / 1048576 : os.totalmem() / 1048576;
  })();
  const loop = monitorEventLoopDelay({ resolution: 20 }); loop.enable();
  let hist = [], lastCpu = process.cpuUsage(), lastT = process.hrtime.bigint(), cur = null;
  setInterval(() => {
    const t = process.hrtime.bigint(), cpu = process.cpuUsage();
    const used = (cpu.user - lastCpu.user) + (cpu.system - lastCpu.system), wall = Number(t - lastT) / 1000;
    lastCpu = cpu; lastT = t;
    const rss = process.memoryUsage().rss / 1048576, sb = sumB();
    let players = 0; rooms.forEach(r => { players += count(r); });
    cur = {
      t: now(), cpu: Math.max(0, Math.min(100, used / wall / cores * 100)), cores: Math.round(cores * 100) / 100, load: os.loadavg()[0],
      memMB: rss, memLimit: memLimitMB, memPct: Math.min(100, rss / memLimitMB * 100),
      lag: loop.percentile(95) / 1e6, sockets: io.engine ? io.engine.clientsCount : 0, rooms: rooms.size, players,
      reqMin: sb.req, err5: sb.err, up: Math.round(process.uptime())
    };
    loop.reset();
    hist.push(cur); if (hist.length > 360) hist.shift();
  }, 10000).unref();
  const pop = []; // players online history, every 30 s
  setInterval(() => {
    const P = livePlayers();
    pop.push({ t: now(), n: P.length, m: P.filter(p => p.s === 'match').length, p: median(P.map(p => p.rtt)) });
    if (pop.length > 120) pop.shift();
  }, 30000).unref();

  /* ---------- admin: health / live ---------- */
  A('get', '/health', (req, res) => res.json({ ok: true, cur, hist, meta: { host: os.hostname(), node: process.version } }));
  A('get', '/live', (req, res) => res.json({ ok: true, players: livePlayers(), rooms: roomList(), hist: pop }));


  /* ---------- Growth & per-user stats (Dev Panel > Growth & Users) ----------
     One record per device id (d.did). Saved permanently in Supabase table public.bb_users (see growth.sql)
     when SUPABASE_SERVICE_KEY is set, otherwise in DATA_DIR/users.json (temporary on Render free = wiped on restart!).
     Every record keeps a PER-DAY history (dd) and the last games (gl) so "today / this week / all time",
     who played which mode and when, installs per day etc. are all permanent and exact.
     Days follow Bangladesh time (UTC+6). Change with env TZ_OFFSET_H. */
  const U = new Map();            // device id -> record
  const dirtyU = new Set();
  const TZ_H = Number.isFinite(+process.env.TZ_OFFSET_H) && process.env.TZ_OFFSET_H !== '' ? +process.env.TZ_OFFSET_H : 6;
  const DAY = 864e5, KEEP_DAYS = 400, KEEP_GAMES = 60;
  const lt = t => new Date(t + TZ_H * 3600000);                 // shifted date: use getUTC* on it = local time
  const dayOf = t => lt(t).toISOString().slice(0, 10);
  const hourOf = t => lt(t).getUTCHours();
  const U_FILE = path.join(DATA_DIR, 'users.json');
  const newU = id => ({ id, uid: '', n: '', c: '', pl: '', first: now(), last: 0, days: [], visits: 0, sec: 0, appSec: 0, app: 0, inst: 0, instAt: 0, ic: 0, games: 0, modes: {}, adC: 0, adD: 0, logins: 0, signup: 0, lastLogin: 0,
    dd: {}, gl: [], hs: new Array(24).fill(0), hg: new Array(24).fill(0), firstGame: 0, lastGame: 0 });
  const fixU = u => { u.dd = u.dd || {}; u.gl = u.gl || []; if (!Array.isArray(u.hs) || u.hs.length !== 24) u.hs = new Array(24).fill(0); if (!Array.isArray(u.hg) || u.hg.length !== 24) u.hg = new Array(24).fill(0); u.modes = u.modes || {}; u.days = u.days || []; return u; };
  const uOf = id => { let u = U.get(id); if (!u) { u = newU(id); U.set(id, u); } return u; };
  const didOf = d => clean(d && d.did, 40);
  /* today's slot of a device record */
  function dayRec(u, t) {
    const k = dayOf(t || now());
    let r = u.dd[k];
    if (!r) {
      r = u.dd[k] = { sec: 0, games: 0, visits: 0, modes: {} };
      const ks = Object.keys(u.dd).sort();
      while (ks.length > KEEP_DAYS) delete u.dd[ks.shift()];
    }
    return r;
  }
  function stamp(u) {
    const t = now(), dd = dayOf(t);
    if (!u.last || t - u.last > 30 * 60000) { u.visits++; dayRec(u, t).visits++; }
    if (u.days[u.days.length - 1] !== dd) { if (!u.days.includes(dd)) u.days.push(dd); if (u.days.length > KEEP_DAYS) u.days.shift(); }
  }
  function touch(d) {
    const id = didOf(d); if (!id) return;
    const u = uOf(id), t = now(), dt = u.last ? t - u.last : 0;
    stamp(u);
    if (u.last && dt > 0 && dt <= 45000) {
      const s = Math.round(dt / 1000);
      u.sec += s; dayRec(u, t).sec += s; u.hs[hourOf(t)] += s;
      if (d.app) u.appSec += s;
    }
    u.last = t;
    if (/^[0-9a-f-]{36}$/i.test(String(d.uid || ''))) u.uid = String(d.uid);
    if (d.n) u.n = clean(d.n, 24);
    if (d.c) u.c = clean(d.c, 2).toLowerCase();
    u.pl = d.pl === 'm' ? 'm' : 'd';
    if (d.app) { u.app = 1; if (!u.inst) { u.inst = 1; u.instAt = t; } }
    if (d.ins && !u.inst) { u.inst = 1; u.instAt = t; }
    dirtyU.add(id);
  }
  const EVS = ['install_click', 'installed', 'ad_click', 'ad_done', 'signup', 'login', 'game'];
  app.post('/api/track', (req, res) => {
    if (rate('trk:' + ipOf(req), 120)) return res.status(429).end();
    let d = req.body;
    if (typeof d === 'string') { try { d = JSON.parse(d); } catch (e) { d = null; } }
    if (!d || typeof d !== 'object') return res.status(400).end();
    const id = didOf(d), ev = String(d.ev || '');
    if (!id || !EVS.includes(ev)) return res.status(400).end();
    const u = uOf(id), t = now();
    stamp(u); u.last = Math.max(u.last, t);
    if (/^[0-9a-f-]{36}$/i.test(String(d.uid || ''))) u.uid = String(d.uid);
    if (d.n) u.n = clean(d.n, 24);
    if (d.c) u.c = clean(d.c, 2).toLowerCase();
    if (d.pl) u.pl = d.pl === 'm' ? 'm' : 'd';
    if (ev === 'install_click') u.ic++;
    else if (ev === 'installed') { u.inst = 1; if (!u.instAt) u.instAt = t; }
    else if (ev === 'ad_click') u.adC++;
    else if (ev === 'ad_done') u.adD++;
    else if (ev === 'signup') u.signup = u.signup || t;
    else if (ev === 'login') { u.logins++; u.lastLogin = t; }
    else if (ev === 'game') {
      /* mode key: online modes keep their name (classic, fog ...), vs computer = "bot:<mode>", puzzles = "puzzle" */
      let m = clean(d.m, 12).toLowerCase() || 'other';
      const w = String(d.w || '');
      if (w === 'puzzle' || m === 'puzzle') m = 'puzzle'; else if (w === 'bot' || m === 'bot') m = (m === 'bot' ? 'bot' : 'bot:' + m);
      u.games++; u.modes[m] = (u.modes[m] || 0) + 1;
      const r = dayRec(u, t); r.games++; r.modes[m] = (r.modes[m] || 0) + 1;
      u.hg[hourOf(t)]++;
      if (!u.firstGame) u.firstGame = t; u.lastGame = t;
      u.gl.push({ t, m }); if (u.gl.length > KEEP_GAMES) u.gl.shift();
    }
    dirtyU.add(id);
    res.status(204).end();
  });

  /* load = MERGE with what already arrived while the load was running, so nothing is lost or doubled */
  function mergeInto(live, old) {
    const add = ['visits', 'sec', 'appSec', 'ic', 'games', 'adC', 'adD', 'logins'];
    add.forEach(k => { live[k] = (live[k] || 0) + (old[k] || 0); });
    live.first = Math.min(live.first || Infinity, old.first || Infinity);
    live.last = Math.max(live.last || 0, old.last || 0);
    ['inst', 'app'].forEach(k => { live[k] = live[k] || old[k] || 0; });
    live.instAt = live.instAt && old.instAt ? Math.min(live.instAt, old.instAt) : (live.instAt || old.instAt || 0);
    live.signup = live.signup && old.signup ? Math.min(live.signup, old.signup) : (live.signup || old.signup || 0);
    live.lastLogin = Math.max(live.lastLogin || 0, old.lastLogin || 0);
    live.uid = live.uid || old.uid || ''; live.n = live.n || old.n || ''; live.c = live.c || old.c || '';
    Object.keys(old.modes || {}).forEach(m => { live.modes[m] = (live.modes[m] || 0) + old.modes[m]; });
    Object.keys(old.dd || {}).forEach(k => {
      const a = live.dd[k] || (live.dd[k] = { sec: 0, games: 0, visits: 0, modes: {} }), b = old.dd[k];
      a.sec += b.sec || 0; a.games += b.games || 0; a.visits += b.visits || 0;
      Object.keys(b.modes || {}).forEach(m => { a.modes[m] = (a.modes[m] || 0) + b.modes[m]; });
    });
    (old.days || []).forEach(k => { if (!live.days.includes(k)) live.days.push(k); }); live.days.sort();
    for (let i = 0; i < 24; i++) { live.hs[i] += (old.hs && old.hs[i]) || 0; live.hg[i] += (old.hg && old.hg[i]) || 0; }
    live.gl = (old.gl || []).concat(live.gl).sort((a, b) => a.t - b.t).slice(-KEEP_GAMES);
    live.firstGame = live.firstGame && old.firstGame ? Math.min(live.firstGame, old.firstGame) : (live.firstGame || old.firstGame || 0);
    live.lastGame = Math.max(live.lastGame || 0, old.lastGame || 0);
  }
  function takeRow(id, data) {
    const old = fixU(Object.assign(newU(id), data));
    const cur = U.get(id);
    if (cur) { mergeInto(fixU(cur), old); dirtyU.add(id); } else U.set(id, old);
  }

  /* ---- load (paged) ----
     Supabase/PostgREST returns at most 1000 rows per request, so everything is read page by page.
     `loaded` stays false until the whole table was read; saveU() refuses to run before that, so
     stored history can never be overwritten by a partial in-memory copy. */
  let loaded = false, loadTimer = null;
  async function loadU() {
    loadTimer = null;
    try {
      if (SBS.ok) {
        const PAGE = 1000;
        for (let off = 0; ; off += PAGE) {
          const r = await SBS.rest('GET', 'bb_users?select=id,data&order=id.asc&limit=' + PAGE + '&offset=' + off);
          if (!r || r.ok === false) throw new Error('HTTP ' + (r && r.status));
          const rows = await r.json();
          if (!Array.isArray(rows)) throw new Error('unexpected response');
          rows.forEach(x => { if (x && x.id && x.data) takeRow(x.id, x.data); });
          if (rows.length < PAGE) break;
        }
      } else {
        try {
          const j = JSON.parse(fs.readFileSync(U_FILE, 'utf8'));
          Object.keys(j).forEach(k => takeRow(k, j[k]));
        } catch (e) { if (!e || e.code !== 'ENOENT') throw e; }   // no file yet = first run, fine
      }
      loaded = true;
      console.log('[growth] loaded ' + U.size + ' users (' + (SBS.ok ? 'supabase' : 'file - TEMPORARY, set SUPABASE_SERVICE_KEY') + ')');
    } catch (e) {
      console.warn('[growth] load failed, retrying in 15 s:', e && e.message, SBS.ok ? '(did you run growth.sql in Supabase?)' : '');
      loadTimer = setTimeout(loadU, 15000);
      if (loadTimer.unref) loadTimer.unref();
    }
  }

  let saving = false;
  async function saveU() {
    if (!loaded || saving || !dirtyU.size) return;     // never save before a successful load
    saving = true;
    try {
      while (dirtyU.size) {
        const ids = Array.from(dirtyU).slice(0, 300); ids.forEach(i => dirtyU.delete(i));
        try {
          if (SBS.ok) {
            const r = await SBS.rest('POST', 'bb_users?on_conflict=id', ids.map(i => ({ id: i, data: U.get(i), updated_at: new Date().toISOString() })), { Prefer: 'resolution=merge-duplicates,return=minimal' });
            if (r && r.ok === false) throw new Error('HTTP ' + r.status);
          } else {
            const o = {}; U.forEach((v, k) => { o[k] = v; });
            fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(U_FILE, JSON.stringify(o)); dirtyU.clear();
          }
        } catch (e) { ids.forEach(i => dirtyU.add(i)); console.warn('[growth] save failed:', e && e.message); break; }
      }
    } finally { saving = false; }
  }
  loadU();
  setInterval(saveU, 15000).unref();
  /* on shutdown: wait for a running save (max 5 s), then flush whatever is still dirty */
  process.on('SIGTERM', async () => {
    try {
      for (let i = 0; i < 50 && saving; i++) await new Promise(r => setTimeout(r, 100));
      await saveU();
    } catch (e) {}
  });

  /* merge device records of the same account into one person */
  function people() {
    const m = new Map();
    U.forEach(u => {
      fixU(u);
      const k = u.uid ? 'u:' + u.uid : 'd:' + u.id;
      let p = m.get(k);
      if (!p) { p = { id: k, uid: u.uid || '', n: u.n || '', c: u.c || '', pl: u.pl, first: u.first, last: u.last, days: new Set(), visits: 0, sec: 0, appSec: 0, inst: 0, instAt: 0, ic: 0, games: 0, modes: {}, adC: 0, adD: 0, logins: 0, signup: 0, lastLogin: 0, devices: 0, dd: {}, gl: [], hs: new Array(24).fill(0), hg: new Array(24).fill(0), firstGame: 0, lastGame: 0 }; m.set(k, p); }
      p.devices++; p.first = Math.min(p.first, u.first || p.first); p.last = Math.max(p.last, u.last || 0);
      if (u.n) p.n = u.n; if (u.c) p.c = u.c;
      u.days.forEach(x => p.days.add(x));
      p.visits += u.visits; p.sec += u.sec; p.appSec += u.appSec; p.ic += u.ic; p.games += u.games; p.adC += u.adC; p.adD += u.adD; p.logins += u.logins;
      if (u.inst) { p.inst = 1; p.instAt = p.instAt ? Math.min(p.instAt, u.instAt || p.instAt) : u.instAt; }
      if (u.signup) p.signup = p.signup ? Math.min(p.signup, u.signup) : u.signup;
      p.lastLogin = Math.max(p.lastLogin, u.lastLogin);
      Object.keys(u.modes).forEach(k2 => { p.modes[k2] = (p.modes[k2] || 0) + u.modes[k2]; });
      Object.keys(u.dd).forEach(k2 => {
        const s = u.dd[k2], r = p.dd[k2] || (p.dd[k2] = { sec: 0, games: 0, visits: 0, modes: {} });
        r.sec += s.sec || 0; r.games += s.games || 0; r.visits += s.visits || 0;
        Object.keys(s.modes || {}).forEach(mm => { r.modes[mm] = (r.modes[mm] || 0) + s.modes[mm]; });
      });
      p.gl = p.gl.concat(u.gl);
      for (let i = 0; i < 24; i++) { p.hs[i] += u.hs[i]; p.hg[i] += u.hg[i]; }
      if (u.firstGame) p.firstGame = p.firstGame ? Math.min(p.firstGame, u.firstGame) : u.firstGame;
      p.lastGame = Math.max(p.lastGame, u.lastGame || 0);
    });
    return Array.from(m.values());
  }
  const sumModes = (into, from) => { Object.keys(from || {}).forEach(k => { into[k] = (into[k] || 0) + from[k]; }); };
  A('get', '/growth', (req, res) => {
    const t = now(), today = dayOf(t), d7 = dayOf(t - 6 * DAY), P = people();
    const days7 = p => Array.from(p.days).filter(x => x >= d7).length;
    const D30 = []; for (let i = 29; i >= 0; i--) D30.push(dayOf(t - i * DAY));
    const D7 = D30.slice(-7), inW = new Set(D7);

    /* ---- per person ---- */
    const out = P.map(p => {
      const d7n = days7(p);
      const status = t - p.first < 2 * DAY ? 'new' : (d7n >= 3 ? 'regular' : (t - p.last > 7 * DAY ? 'inactive' : 'casual'));
      const td = p.dd[today] || { sec: 0, games: 0, visits: 0, modes: {} };
      const wk = { sec: 0, games: 0, visits: 0, modes: {} };
      D7.forEach(k => { const r = p.dd[k]; if (!r) return; wk.sec += r.sec; wk.games += r.games; wk.visits += r.visits; sumModes(wk.modes, r.modes); });
      const daily = {}; D30.forEach(k => { const r = p.dd[k]; if (r && (r.sec || r.games || r.visits)) daily[k] = { s: r.sec, g: r.games, v: r.visits, m: r.modes }; });
      return { id: p.id, uid: p.uid, n: p.n, c: p.c, pl: p.pl, acct: !!p.uid, first: p.first, last: p.last, days: p.days.size, days7: d7n, visits: p.visits, sec: p.sec, appSec: p.appSec,
        inst: p.inst, instAt: p.instAt, ic: p.ic, games: p.games, modes: p.modes, adC: p.adC, adD: p.adD, logins: p.logins, signup: p.signup, lastLogin: p.lastLogin, devices: p.devices, status,
        firstGame: p.firstGame, lastGame: p.lastGame,
        today: { sec: td.sec, games: td.games, visits: td.visits, modes: td.modes },
        week: { sec: wk.sec, games: wk.games, visits: wk.visits, modes: wk.modes },
        daily, recent: p.gl.sort((a, b) => b.t - a.t).slice(0, 12) };
    });
    const sum = f => out.reduce((a, x) => a + f(x), 0), cnt = f => out.filter(f).length;
    const dmap = new Map(P.map(p => [p.id, p.days]));
    const coh = n => { const el = out.filter(p => t - p.first >= n * DAY), want = p => dayOf(p.first + n * DAY); return { n: el.length, back: el.filter(p => Array.from(dmap.get(p.id)).some(x => x >= want(p))).length }; };
    const modes = {}; out.forEach(p => sumModes(modes, p.modes));

    /* ---- one row per day (last 30 days) ---- */
    const rows = D30.map(k => ({ d: k, n: 0, a: 0, pl: 0, g: 0, i: 0, s: 0, m: {} })), rm = {}; rows.forEach(r => { rm[r.d] = r; });
    P.forEach(p => {
      const f = rm[dayOf(p.first)]; if (f) f.n++;
      if (p.inst && p.instAt && rm[dayOf(p.instAt)]) rm[dayOf(p.instAt)].i++;
      p.days.forEach(k => { if (rm[k]) rm[k].a++; });
      Object.keys(p.dd).forEach(k => {
        const r = rm[k]; if (!r) return; const s = p.dd[k];
        r.s += s.sec; r.g += s.games; if (s.games > 0) r.pl++; sumModes(r.m, s.modes);
      });
    });

    /* ---- the three periods: today / last 7 days / all time ---- */
    function period(from, to) {            // from..to = local date strings, inclusive; from '' = all time
      const inR = k => (!from || k >= from) && k <= to;
      const o = { from: from, to: to, active: 0, newUsers: 0, installs: 0, players: 0, games: 0, sec: 0, visits: 0, signups: 0, modes: {}, modePlayers: {}, guests: 0, accounts: 0 };
      P.forEach(p => {
        const dk = Array.from(p.days).filter(inR);
        const isActive = dk.length > 0;
        if (isActive) { o.active++; if (p.uid) o.accounts++; else o.guests++; }
        if (inR(dayOf(p.first))) o.newUsers++;
        if (p.inst && p.instAt && inR(dayOf(p.instAt))) o.installs++;
        if (p.signup && inR(dayOf(p.signup))) o.signups++;
        let g = 0; const pm = {};
        Object.keys(p.dd).forEach(k => { if (!inR(k)) return; const s = p.dd[k]; o.sec += s.sec; o.visits += s.visits; g += s.games; sumModes(pm, s.modes); });
        if (!from) { g = p.games; Object.keys(p.modes).forEach(k => { pm[k] = p.modes[k]; }); }
        if (g > 0) { o.players++; o.games += g; sumModes(o.modes, pm); Object.keys(pm).forEach(k => { if (pm[k] > 0) o.modePlayers[k] = (o.modePlayers[k] || 0) + 1; }); }
      });
      if (!from) { o.sec = sum(x => x.sec); o.visits = sum(x => x.visits); }
      return o;
    }
    const range = { tz: 'UTC' + (TZ_H >= 0 ? '+' : '') + TZ_H, today: today, trackingSince: P.length ? Math.min.apply(null, P.map(p => p.first)) : t, firstGameAt: P.reduce((a, p) => p.firstGame && (!a || p.firstGame < a) ? p.firstGame : a, 0),
      day: period(today, today), week: period(d7, today), all: period('', today) };

    /* ---- busiest hours (all time, local time) ---- */
    const hours = []; for (let h = 0; h < 24; h++) hours.push({ h, g: P.reduce((a, p) => a + p.hg[h], 0), s: P.reduce((a, p) => a + p.hs[h], 0) });

    out.sort((a, b) => b.last - a.last);
    res.json({ ok: true, now: t, off: TZ_H, store: SBS.ok ? 'supabase' : 'file (temporary)', permanent: !!SBS.ok, loaded,
      tot: { people: out.length, accounts: cnt(x => x.acct), guests: cnt(x => !x.acct), installed: cnt(x => x.inst), appUsers: cnt(x => x.appSec > 0), dau: cnt(x => dayOf(x.last) === today), wau: cnt(x => t - x.last <= 7 * DAY),
        regular: cnt(x => x.status === 'regular'), installClicks: sum(x => x.ic), adClicks: sum(x => x.adC), adDone: sum(x => x.adD), logins: sum(x => x.logins), signups: cnt(x => x.signup), games: sum(x => x.games), sec: sum(x => x.sec), appSec: sum(x => x.appSec),
        d1: coh(1), d7: coh(7) },
      range, daily: rows, hours, modes, series: rows.slice(-14).map(r => ({ d: r.d, n: r.n, a: r.a })), users: out.slice(0, 1000) });
  });

  /* ---------- Suggestions & Reports (player -> developers) ----------
     Players send a message from the game (More / Settings / after a match).
     Every admin sees the same list in Dev Panel > Suggestions & Reports, with who sent it
     (name, account id, device id), when, and the match it came from. */
  const FBL = [];                                   // newest first, max 1000
  const FB_MAX = 1000, FB_FILE = path.join(DATA_DIR, 'feedback.json');
  const FB_TYPES = ['sg', 'bg', 'rp'];
  let fbLoaded = false;
  const fbSort = () => { FBL.sort((a, b) => b.at - a.at); if (FBL.length > FB_MAX) FBL.length = FB_MAX; };
  function fbSave(x) {
    if (SBS.ok) {
      Promise.resolve(SBS.rest('POST', 'bb_feedback?on_conflict=id', [{ id: x.id, data: x, created_at: new Date(x.at).toISOString() }], { Prefer: 'resolution=merge-duplicates,return=minimal' }))
        .then(r => { if (r && r.ok === false) console.warn('[feedback] save failed: HTTP ' + r.status + ' (did you run feedback.sql in Supabase?)'); })
        .catch(e => console.warn('[feedback] save failed:', e && e.message));
    } else {
      try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFile(FB_FILE, JSON.stringify(FBL), () => {}); } catch (e) {}
    }
  }
  async function loadFb() {
    try {
      let rows = [];
      if (SBS.ok) {
        const r = await SBS.rest('GET', 'bb_feedback?select=data&order=created_at.desc&limit=1000');
        if (!r || r.ok === false) throw new Error('HTTP ' + (r && r.status));
        rows = (await r.json()).map(x => x && x.data).filter(Boolean);
      } else {
        try { rows = JSON.parse(fs.readFileSync(FB_FILE, 'utf8')); } catch (e) { if (!e || e.code !== 'ENOENT') throw e; }
      }
      const have = new Set(FBL.map(x => x.id));
      rows.forEach(x => { if (x && x.id && !have.has(x.id)) FBL.push(x); });
      fbSort(); fbLoaded = true;
      console.log('[feedback] loaded ' + FBL.length + ' messages (' + (SBS.ok ? 'supabase' : 'file - TEMPORARY, set SUPABASE_SERVICE_KEY') + ')');
    } catch (e) {
      console.warn('[feedback] load failed, retrying in 15 s:', e && e.message, SBS.ok ? '(did you run feedback.sql in Supabase?)' : '');
      const t = setTimeout(loadFb, 15000); if (t.unref) t.unref();
    }
  }
  loadFb();

  app.post('/api/feedback', async (req, res) => {
    if (rate('fb:' + ipOf(req), 6)) return res.status(429).end();
    let d = req.body;
    if (typeof d === 'string') { try { d = JSON.parse(d); } catch (e) { d = null; } }
    if (!d || typeof d !== 'object') return res.status(400).end();
    const text = clean(d.text, 600), did = clean(d.did, 40);
    if (!text || text.length < 5 || !did) return res.status(400).end();
    if (rate('fbd:' + did, 4)) return res.status(429).end();
    const t = FB_TYPES.includes(d.t) ? d.t : 'sg';
    const uid = /^[0-9a-f-]{36}$/i.test(String(d.uid || '')) ? String(d.uid) : '';
    let verified = false;
    if (uid && d.tok) { try { verified = !!(await verifyUser(uid, String(d.tok))); } catch (e) {} }
    let ctx = null;
    if (d.ctx && typeof d.ctx === 'object') {
      const c = d.ctx;
      ctx = { res: clean(c.res, 30), mode: clean(c.mode, 12), gm: clean(c.gm, 12), room: clean(c.room, 16), why: clean(c.why, 120),
        names: Array.isArray(c.names) ? c.names.slice(0, 4).map(n => clean(n, 24)) : [], tn: Math.max(0, Math.min(999, Math.round(+c.tn) || 0)) };
    }
    const x = { id: crypto.randomBytes(6).toString('hex'), at: now(), t, text, did, uid: verified ? uid : '', claimedUid: verified ? '' : uid, verified,
      n: clean(d.n, 24), c: clean(d.c, 2).toLowerCase(), pl: d.pl === 'm' ? 'm' : 'd', ver: clean(d.ver, 10), ip: ipHash(ipOf(req)), ctx, status: 'new', by: '', upd: 0 };
    FBL.unshift(x); fbSort(); fbSave(x);
    console.log('[feedback] ' + t + ' from ' + (x.n || '?') + ' (' + (x.uid || did) + ')');
    res.status(204).end();
  });

  A('get', '/feedback', (req, res) => {
    const cnt = {}; FBL.forEach(x => { const k = x.uid || x.claimedUid || x.did; cnt[k] = (cnt[k] || 0) + 1; });
    res.json({ ok: true, permanent: !!SBS.ok, loaded: fbLoaded, newCount: FBL.filter(x => x.status === 'new').length,
      list: FBL.slice(0, 500).map(x => Object.assign({}, x, { uid: x.uid || x.claimedUid || '', verified: !!x.verified, cnt: cnt[x.uid || x.claimedUid || x.did] || 1 })) });
  });
  A('post', '/feedback/status', (req, res, a) => {
    const b = req.body || {}, x = FBL.find(y => y.id === clean(b.id, 20));
    if (!x) return res.status(404).json({ ok: false, error: 'Message not found' });
    if (!['new', 'seen', 'fixed'].includes(b.status)) return res.status(400).json({ ok: false, error: 'Bad status' });
    x.status = b.status; x.by = a.email; x.upd = now(); fbSave(x);
    log(a, 'feedback ' + x.id + ' -> ' + x.status); res.json({ ok: true });
  });

  /* ---------- admin: rooms ---------- */
  function roomList() {
    const t = now(), out = [];
    for (const r of rooms.values()) {
      const h = r.seats[r.host], bots = r.bots || [];
      out.push({
        code: r.code, mode: r.mode, pub: !!(r.pub || r.q), q: !!r.q, started: !!r.started,
        host: h ? h.n : '', n: count(r), cap: r.cap, ageSec: Math.round((t - r.createdAt) / 1000), idleSec: Math.round((t - (r.lastMove || r.createdAt)) / 1000),
        seats: r.seats.map((s, i) => {
          if (!s) return bots.includes(i + 1) ? { role: i + 1, bot: true, name: 'Bot ' + (i + 1) } : { role: i + 1 };
          const k = keyOfSeat(s), st = k ? statOf(k) : null;
          const cut = t - 864e5;
          return { role: i + 1, name: s.n, uid: s.uid || '', ipHash: s.ip || '', leaves24h: st ? st.leaves.filter(x => x > cut).length : 0,
            reports: st ? st.reports : 0, chatFlags: st ? st.chat : 0, prevBans: (k && banCount[k]) || 0 };
        })
      });
    }
    return out;
  }
  A('get', '/rooms', (req, res) => res.json({ ok: true, rooms: roomList() }));

  A('post', '/room/reset', (req, res, a) => {
    const r = rooms.get(clean((req.body || {}).code, 4).toUpperCase());
    if (!r) return res.status(404).json({ ok: false, error: 'Room not found' });
    /* every seat "asks for a rematch" -> the clients start a fresh game together */
    for (let i = 1; i <= r.cap; i++) io.to(r.code).emit('m', { k: 'rr', p: i });
    r.lastMove = now();
    log(a, 'reset room ' + r.code); res.json({ ok: true });
  });
  A('post', '/room/close', (req, res, a) => {
    const r = rooms.get(clean((req.body || {}).code, 4).toUpperCase());
    if (!r) return res.status(404).json({ ok: false, error: 'Room not found' });
    io.to(r.code).emit('room-closed', { by: 'admin' });
    r.seats.forEach(s => { const so = s && io.sockets.sockets.get(s.id); if (so) { so.leave(r.code); so.data.room = null; so.data.seat = -1; } });
    rooms.delete(r.code);
    log(a, 'closed room ' + r.code); res.json({ ok: true });
  });

  const seatOf = b => {
    const r = rooms.get(clean(b.code, 4).toUpperCase()), role = Math.round(+b.role);
    const s = r && role >= 1 && role <= r.cap ? r.seats[role - 1] : null;
    return { r, s, so: s && io.sockets.sockets.get(s.id) };
  };
  A('post', '/kick', (req, res, a) => {
    const b = req.body || {}, { s, so } = seatOf(b);
    if (!s) return res.status(404).json({ ok: false, error: 'Player not in that seat any more' });
    if (so) { so.emit('kicked', { reason: clean(b.reason, 120) }); leave(so); }
    log(a, 'kicked ' + s.n + ' from ' + b.code); res.json({ ok: true });
  });
  A('post', '/ban', (req, res, a) => {
    const b = req.body || {}, { s, so } = seatOf(b);
    const key = s ? keyOfSeat(s) : (/^[0-9a-f-]{36}$/i.test(String(b.uid || '')) ? String(b.uid) : '');
    if (!key) return res.status(404).json({ ok: false, error: 'Player not found' });
    if (s && s.uid && s.uid === a.uid) return res.status(400).json({ ok: false, error: 'You cannot ban yourself' });
    const hours = Math.max(0, Math.min(24 * 365, +b.hours || 0));
    const until = hours ? now() + hours * 3600000 : 0;
    const reason = clean(b.reason, 120);
    bans[key] = { name: clean((s && s.n) || b.name, 24) || key, reason, until, by: a.email, at: now() };
    banCount[key] = (banCount[key] || 0) + 1; saveBans();
    if (so) { so.emit('banned', { reason, until }); leave(so); setTimeout(() => { try { so.disconnect(true); } catch (e) {} }, 300); }
    log(a, 'banned ' + key + (hours ? ' for ' + hours + 'h' : ' permanently')); res.json({ ok: true });
  });
  A('get', '/bans', (req, res) => {
    const out = [];
    for (const k of Object.keys(bans)) { const b = activeBan(k); if (b) out.push({ uid: k, name: b.name, reason: b.reason, until: b.until, by: b.by, at: b.at }); }
    res.json({ ok: true, bans: out.sort((x, y) => y.at - x.at) });
  });
  A('post', '/unban', (req, res, a) => {
    const key = clean((req.body || {}).uid, 64);
    if (bans[key]) { delete bans[key]; saveBans(); }
    log(a, 'unbanned ' + key); res.json({ ok: true });
  });

  /* ---------- admin: announcements ---------- */
  const LEVELS = ['info', 'warn', 'urgent', 'event'];
  A('get', '/announcements', (req, res) => res.json({ ok: true, list: ann.slice(0, 30).map(a => ({ id: a.id, level: a.level, text: a.text, created: a.created, exp: a.exp, cleared: !!a.cleared, by: a.by })) }));
  A('post', '/announce', (req, res, a) => {
    const b = req.body || {}, text = {};
    ['en', 'bn', 'hi', 'es'].forEach(c => { const v = clean(b.text && b.text[c], 300); if (v) text[c] = v; });
    if (!text.en) return res.status(400).json({ ok: false, error: 'English text is required' });
    const level = LEVELS.includes(b.level) ? b.level : 'info', mins = Math.max(0, Math.min(240, +b.mins || 0));
    const ttl = Math.max(1, Math.min(240, +b.ttl || 20)), t = now();
    const at = mins ? t + mins * 60000 : 0;
    const exp = b.sticky ? (at || t) + 60 * 60000 : (at || t) + ttl * 60000;
    const x = { id: crypto.randomBytes(6).toString('hex'), level, text, at, exp, created: t, by: a.email };
    ann.unshift(x); if (ann.length > 50) ann.pop();
    io.emit('announce', { id: x.id, level, text, at, exp, now: t });
    log(a, 'announcement ' + x.id); res.json({ ok: true, id: x.id });
  });
  A('post', '/announce/clear', (req, res, a) => {
    const b = req.body || {};
    if (b.all) { ann.forEach(x => { x.cleared = true; }); io.emit('announce-clear', { all: true }); }
    else { const x = ann.find(y => y.id === clean(b.id, 20)); if (x) x.cleared = true; io.emit('announce-clear', { id: clean(b.id, 20) }); }
    log(a, 'cleared announcements'); res.json({ ok: true });
  });

  return hooks;
};
