require("dotenv").config();

const crypto = require("node:crypto");
const path = require("node:path");
const express = require("express");
const { createClient } = require("@libsql/client");
const bcrypt = require("bcryptjs");
const session = require("express-session");
const { rateLimit } = require("express-rate-limit");

const app = express();
app.set("trust proxy", 1);
const port = Number(process.env.PORT) || 3000;
const isProduction = process.env.NODE_ENV === "production";

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  throw new Error("Set SESSION_SECRET to a random value of at least 32 characters.");
}

const sqlite = createClient({
  url: process.env.TURSO_DATABASE_URL,
  authToken: process.env.TURSO_AUTH_TOKEN,
});

async function initDb() {
  await sqlite.execute(`CREATE TABLE IF NOT EXISTS projects (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, type TEXT, created_at TEXT NOT NULL);`);
  await sqlite.execute(`CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, project_id TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);`);
  await sqlite.execute(`CREATE TABLE IF NOT EXISTS password_reset_tokens (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, expires_at INTEGER NOT NULL, used_at INTEGER, created_at INTEGER NOT NULL);`);
  await sqlite.execute(`CREATE TABLE IF NOT EXISTS assets (asset_id TEXT PRIMARY KEY, name TEXT NOT NULL, type TEXT, os TEXT, owner TEXT, project_id TEXT, user_id TEXT, hostname TEXT, mac TEXT, cpu REAL, mem REAL, disk REAL, uptime INTEGER, latitude REAL, longitude REAL, status TEXT NOT NULL DEFAULT 'pending', token_hash TEXT, created_at TEXT NOT NULL, enrolled_at TEXT, last_seen TEXT);`);
  await sqlite.execute(`CREATE TABLE IF NOT EXISTS enroll_sessions (session_id TEXT PRIMARY KEY, asset_id TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, claimed_at TEXT);`);
  await sqlite.execute(`CREATE TABLE IF NOT EXISTS asset_events (id INTEGER PRIMARY KEY AUTOINCREMENT, asset_id TEXT NOT NULL, ts TEXT NOT NULL, type TEXT NOT NULL, severity TEXT NOT NULL, detail TEXT);`);
  await sqlite.execute(`CREATE TABLE IF NOT EXISTS sessions (sid TEXT PRIMARY KEY, sess TEXT NOT NULL, expire INTEGER NOT NULL);`);
  await sqlite.execute(`CREATE TABLE IF NOT EXISTS traffic_stats (id INTEGER PRIMARY KEY CHECK (id = 1), total_requests INTEGER DEFAULT 0, last_reset TEXT NOT NULL);`);
  const now = new Date().toISOString();
  await sqlite.execute(`INSERT INTO traffic_stats (id, total_requests, last_reset) VALUES (1, 0, '${now}') ON CONFLICT(id) DO NOTHING;`);
}
initDb().catch(console.error);

app.use(express.json({ limit: "10kb" }));

app.use(async (req, res, next) => {
  if (req.path.startsWith("/api/")) {
    try { sqlite.execute(`UPDATE traffic_stats SET total_requests = total_requests + 1 WHERE id = 1`).catch(console.error); } catch (err) {}
  }
  next();
});

const { Store } = require("express-session");
class TursoSessionStore extends Store {
  constructor(options) { super(options); this.client = options.client; this.tableName = options.tableName || "sessions"; }
  async get(sid, callback) {
    try {
      const result = await this.client.execute({ sql: `SELECT sess FROM ${this.tableName} WHERE sid = ? AND expire > ?`, args: [sid, Date.now()] });
      if (!result.rows[0]) return callback(null, null);
      callback(null, JSON.parse(result.rows[0].sess));
    } catch (err) { callback(err); }
  }
  async set(sid, sessionData, callback) {
    try {
      const expire = sessionData.cookie.expires ? new Date(sessionData.cookie.expires).getTime() : Date.now() + 86400000;
      await this.client.execute({ sql: `INSERT INTO ${this.tableName} (sid, sess, expire) VALUES (?, ?, ?) ON CONFLICT(sid) DO UPDATE SET sess = excluded.sess, expire = excluded.expire`, args: [sid, JSON.stringify(sessionData), expire] });
      callback(null);
    } catch (err) { callback(err); }
  }
  async destroy(sid, callback) {
    try { await this.client.execute({ sql: `DELETE FROM ${this.tableName} WHERE sid = ?`, args: [sid] }); callback(null); } catch (err) { callback(err); }
  }
}

app.use(session({
  name: "nshieldops.sid",
  store: new TursoSessionStore({ client: sqlite }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: isProduction ? "none" : "lax", secure: isProduction, maxAge: 8 * 60 * 60 * 1000 }
}));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, message: { error: "Too many attempts." } });
const sha256 = s => crypto.createHash("sha256").update(s).digest("hex");
const nowIso = () => new Date().toISOString();
const baseUrl = () => process.env.APP_BASE_URL || `http://localhost:${port}`;

function requireUser(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: "Sign in first." });
  req.userId = req.session.userId;
  next();
}

async function requireAssetToken(req, res, next) {
  const h = req.headers.authorization || "";
  const m = h.match(/^Bearer\s+(.+)$/);
  if (!m) return res.status(401).json({ error: "missing bearer token" });
  const result = await sqlite.execute({ sql: "SELECT * FROM assets WHERE token_hash = ?", args: [sha256(m[1])] });
  if (!result.rows[0]) return res.status(401).json({ error: "invalid token" });
  req.asset = result.rows[0];
  next();
}

app.post("/api/auth/signup", async (req, res, next) => {
  try {
    const { name, email, password, project_id } = req.body;
    if (!name || !email || password.length < 12) throw new Error("Invalid input");
    const id = crypto.randomUUID();
    const passwordHash = await bcrypt.hash(password, 12);
    await sqlite.execute({ sql: `INSERT INTO users (id, name, email, password_hash, project_id) VALUES (?, ?, ?, ?, ?)`, args: [id, name, email, passwordHash, project_id || null] });
    req.session.userId = id;
    res.status(201).json({ user: { id, name, email, project_id } });
  } catch (e) {
    if (e.message && e.message.includes("UNIQUE constraint failed")) return res.status(409).json({ error: "Email already exists." });
    next(e);
  }
});

app.post("/api/auth/login", async (req, res, next) => {
  try {
    const { email, password } = req.body;
    const result = await sqlite.execute({ sql: "SELECT * FROM users WHERE email = ?", args: [email] });
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) return res.status(401).json({ error: "Invalid credentials" });
    req.session.userId = user.id;
    res.json({ user: { id: user.id, name: user.name, email: user.email, project_id: user.project_id } });
  } catch (e) { next(e); }
});

app.get("/api/auth/me", async (req, res) => {
  if (!req.session.userId) return res.status(401).json({ error: "Not signed in." });
  const result = await sqlite.execute({ sql: "SELECT id, name, email, project_id FROM users WHERE id = ?", args: [req.session.userId] });
  const user = result.rows[0];
  if (!user) return res.status(401).json({ error: "Not signed in." });
  res.json({ user });
});

app.post("/api/auth/logout", (req, res) => req.session.destroy(() => res.status(204).end()));

app.get("/api/users", requireUser, async (req, res) => {
  const userRes = await sqlite.execute({ sql: "SELECT * FROM users WHERE id = ?", args: [req.userId] });
  const user = userRes.rows[0];
  if (!user.project_id) {
    const allRes = await sqlite.execute("SELECT id, name, email, project_id FROM users ORDER BY created_at ASC");
    return res.json(allRes.rows);
  }
  const projRes = await sqlite.execute({ sql: "SELECT id, name, email, project_id FROM users WHERE project_id = ?", args: [user.project_id] });
  res.json(projRes.rows);
});

app.get("/api/projects", requireUser, async (req, res) => {
  const userRes = await sqlite.execute({ sql: "SELECT project_id FROM users WHERE id = ?", args: [req.userId] });
  const user = userRes.rows[0];
  if (user.project_id) {
    const pRes = await sqlite.execute({ sql: "SELECT * FROM projects WHERE id = ?", args: [user.project_id] });
    return res.json(pRes.rows);
  }
  const allRes = await sqlite.execute({ sql: "SELECT * FROM projects WHERE user_id = ? ORDER BY created_at DESC", args: [req.userId] });
  res.json(allRes.rows);
});

app.post("/api/projects", requireUser, async (req, res) => {
  const { name, type } = req.body;
  if (!name) return res.status(400).json({ error: "Project name required" });
  const id = crypto.randomUUID();
  await sqlite.execute({ sql: "INSERT INTO projects (id, user_id, name, type, created_at) VALUES (?, ?, ?, ?, ?)", args: [id, req.userId, name, type || "Security operations", nowIso()] });
  res.json({ id, name, type });
});

app.delete("/api/users/:id", requireUser, async (req, res) => {
  if (req.params.id === req.userId) return res.status(400).json({ error: "Cannot delete yourself." });
  const userRes = await sqlite.execute({ sql: "SELECT project_id FROM users WHERE id = ?", args: [req.params.id] });
  const targetUser = userRes.rows[0];
  if (targetUser && targetUser.project_id) {
    const adminRes = await sqlite.execute({ sql: "SELECT user_id FROM projects WHERE id = ?", args: [targetUser.project_id] });
    if (adminRes.rows[0]?.user_id !== req.userId) return res.status(403).json({ error: "Only the Project Manager can delete users." });
  } else if (targetUser && !targetUser.project_id) {
    return res.status(403).json({ error: "Only the Project Manager can delete users." });
  }
  await sqlite.execute({ sql: "DELETE FROM users WHERE id = ?", args: [req.params.id] });
  res.json({ ok: true });
});

app.delete("/api/assets/:id", requireUser, async (req, res) => {
  const assetRes = await sqlite.execute({ sql: "SELECT project_id FROM assets WHERE asset_id = ?", args: [req.params.id] });
  const asset = assetRes.rows[0];
  if (asset && asset.project_id) {
    const adminRes = await sqlite.execute({ sql: "SELECT user_id FROM projects WHERE id = ?", args: [asset.project_id] });
    if (adminRes.rows[0]?.user_id !== req.userId) return res.status(403).json({ error: "Only the Project Manager can remove assets." });
  } else if (asset && !asset.project_id) {
    if (asset.user_id !== req.userId) return res.status(403).json({ error: "Only the Project Manager can remove assets." });
  }
  await sqlite.execute({ sql: "DELETE FROM assets WHERE asset_id = ?", args: [req.params.id] });
  res.json({ ok: true });
});

app.post("/api/enroll/sessions", requireUser, async (req, res) => {
  const { name, type, os, project_id } = req.body;
  const asset_id = crypto.randomUUID();
  const session_id = crypto.randomBytes(18).toString("hex");
  const created = new Date();
  const expires = new Date(created.getTime() + 30 * 60 * 1000);
  await sqlite.batch([
    { sql: "INSERT INTO assets (asset_id, name, type, os, project_id, user_id, status, created_at) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)", args: [asset_id, name, type || null, os || null, project_id || null, req.userId, created.toISOString()] },
    { sql: "INSERT INTO enroll_sessions (session_id, asset_id, created_at, expires_at) VALUES (?, ?, ?, ?)", args: [session_id, asset_id, created.toISOString(), expires.toISOString()] }
  ]);
  const enrollUrl = `${baseUrl()}/enroll/${session_id}`;
  res.json({ asset_id, enroll_url: enrollUrl });
});

app.get("/enroll/:session_id", async (req, res) => {
  const sRes = await sqlite.execute({ sql: "SELECT * FROM enroll_sessions WHERE session_id = ?", args: [req.params.session_id] });
  const s = sRes.rows[0];
  if (!s) return res.status(404).send("<h1>Invalid link</h1>");
  if (s.claimed_at) return res.status(410).send("<h1>Already enrolled</h1>");
  if (new Date(s.expires_at) < new Date()) return res.status(410).send("<h1>Link expired</h1>");

  res.send(`
    <!DOCTYPE html>
    <html lang="en">
    <head>
      <meta charset="UTF-8">
      <meta name="viewport" content="width=device-width, initial-scale=1.0">
      <title>NShieldOps - Device Authorization</title>
      <style>
        body { font-family: 'Segoe UI', system-ui, sans-serif; background: #0b1220; color: #fff; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .card { background: #111b2d; padding: 40px; border-radius: 16px; box-shadow: 0 16px 38px rgba(0,0,0,0.5); width: 100%; max-width: 400px; border: 1px solid rgba(148, 163, 184, 0.2); }
        h1 { font-size: 24px; margin-bottom: 10px; color: #60a5fa; text-align: center; }
        p { color: #94a3b8; text-align: center; margin-bottom: 30px; font-size: 14px; line-height: 1.5; }
        label { display: block; margin-bottom: 8px; font-size: 13px; font-weight: 600; color: #e5eefb; }
        input { width: 100%; padding: 12px; margin-bottom: 20px; background: #0b1220; border: 1px solid rgba(148, 163, 184, 0.2); color: #fff; border-radius: 8px; box-sizing: border-box; }
        button { width: 100%; padding: 14px; background: #3269b8; border: none; color: white; border-radius: 8px; font-weight: bold; cursor: pointer; transition: 0.2s; }
        button:hover { background: #4a85d6; }
        .success { display: none; text-align: center; }
        .success h2 { color: #34d399; }
        .download-btn { display: block; text-align: center; padding: 12px; border-radius: 8px; text-decoration: none; font-weight: bold; margin-bottom: 10px; }
      </style>
    </head>
    <body>
      <div class="card" id="authCard">
        <h1>Device Authorization</h1>
        <p>NShieldOps Security is requesting permission to monitor this device.</p>
        <form id="authForm">
          <label>Your Name</label>
          <input type="text" id="userName" placeholder="e.g. John Doe" required>
          <label>System Name (Hostname)</label>
          <input type="text" id="hostName" placeholder="e.g. John-Laptop" required>
          <button type="submit" id="submitBtn">Authorize Device</button>
        </form>
      </div>

      <div class="card success" id="successCard">
        <h2>✅ Device Authorized!</h2>
        <p id="downloadText" style="margin-bottom: 20px;">Download the installer for your operating system to complete setup.</p>
        
        <a id="winDownload" class="download-btn" style="background: #3269b8; color: white;">Download Windows Installer (.bat)</a>
        <a id="unixDownload" class="download-btn" style="background: #34d399; color: #0b1220;">Download Linux/Mac Script (.sh)</a>
      </div>

      <script>
        let sessionId = "${req.params.session_id}";

        const userAgent = window.navigator.userAgent.toLowerCase();
        const isWindows = userAgent.includes("windows");

        document.getElementById('authForm').addEventListener('submit', async (e) => {
          e.preventDefault();
          const btn = document.getElementById('submitBtn');
          btn.disabled = true; btn.textContent = "Authorizing...";
          
          try {
            const res = await fetch('/api/enroll/' + sessionId + '/authorize', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                user_name: document.getElementById('userName').value,
                hostname: document.getElementById('hostName').value
              })
            });
            if (!res.ok) throw new Error(await res.text());
            const data = await res.json();
            
            document.getElementById('authCard').style.display = 'none';
            document.getElementById('successCard').style.display = 'block';

            const winLink = document.getElementById('winDownload');
            const unixLink = document.getElementById('unixDownload');

            if (isWindows) {
              unixLink.style.display = 'none';
              document.getElementById('downloadText').innerText = "Your Windows device is authorized. Download the installer below.";
            } else {
              winLink.style.display = 'none';
              document.getElementById('downloadText').innerText = "Your Mac/Linux device is authorized. Download the script below.";
            }

            winLink.href = "/installer/win?token=" + data.token + "&server=" + encodeURIComponent("${baseUrl()}");
            unixLink.href = "/installer/unix?token=" + data.token + "&server=" + encodeURIComponent("${baseUrl()}");

          } catch (err) {
            alert("Error: " + err.message);
            btn.disabled = false; btn.textContent = "Authorize Device";
          }
        });
      </script>
    </body>
    </html>
  `);
});

app.post("/api/enroll/:session_id/authorize", async (req, res) => {
  const { user_name, hostname } = req.body;
  if (!user_name || !hostname) return res.status(400).json({ error: "Name and Hostname required" });

  const sRes = await sqlite.execute({ sql: "SELECT * FROM enroll_sessions WHERE session_id = ?", args: [req.params.session_id] });
  const s = sRes.rows[0];
  if (!s || s.claimed_at) return res.status(409).json({ error: "Invalid session" });

  const assetToken = crypto.randomBytes(32).toString("hex");
  await sqlite.batch([
    { sql: "UPDATE enroll_sessions SET claimed_at = ? WHERE session_id = ?", args: [nowIso(), req.params.session_id] },
    { sql: "UPDATE assets SET status = 'enrolled', token_hash = ?, hostname = ?, owner = ?, enrolled_at = ? WHERE asset_id = ?", args: [sha256(assetToken), hostname, user_name, nowIso(), s.asset_id] }
  ]);

  res.json({ ok: true, token: assetToken });
});

// UPDATED: Auto-install dependencies using venv to bypass PEP 668
app.get("/installer/unix", (req, res) => {
  const { token, server } = req.query;
  res.type("application/x-sh").send(`
#!/bin/bash
echo "Installing NShieldOps Agent..."

echo "Downloading agent..."
curl -sO ${server}/agent.py

echo "Setting up isolated environment..."
python3 -m venv .nshieldops_venv || { echo "Failed to create venv. Ensure python3-venv is installed."; exit 1; }

echo "Installing dependencies..."
.nshieldops_venv/bin/pip install requests psutil geocoder

echo "Starting NShieldOps Agent..."
.nshieldops_venv/bin/python agent.py --token ${token} --server ${server}
  `.trim());
});

app.get("/installer/win", (req, res) => {
  const { token, server } = req.query;
  res.type("application/x-msdownload").send(`
@echo off
echo Installing NShieldOps Agent...

curl -sO ${server}/agent.py

echo Setting up isolated environment...
python -m venv .nshieldops_venv
if %errorlevel% neq 0 (
    echo Failed to create venv. Ensure Python is installed and added to PATH.
    pause
    exit /b
)

.nshieldops_venv\\Scripts\\pip install requests psutil geocoder

echo Starting NShieldOps Agent...
.nshieldops_venv\\Scripts\\python agent.py --token ${token} --server ${server}
pause
  `.trim());
});

app.get("/agent.py", (req, res) => {
  res.download(path.join(__dirname, "agent.py"));
});

app.post("/api/heartbeat", requireAssetToken, async (req, res) => {
  const b = req.body;
  await sqlite.execute({ sql: "UPDATE assets SET status = 'online', last_seen = ?, cpu = ?, mem = ?, disk = ?, uptime = ?, latitude = ?, longitude = ? WHERE asset_id = ?", args: [nowIso(), b.cpu, b.mem, b.disk, b.uptime, b.latitude, b.longitude, req.asset.asset_id] });
  if (b.cpu > 80 || b.mem > 80) {
    await sqlite.execute({ sql: "INSERT INTO asset_events (asset_id, ts, type, severity, detail) VALUES (?, ?, 'high_usage', 'medium', ?)", args: [req.asset.asset_id, nowIso(), `CPU: ${b.cpu}%, RAM: ${b.mem}%`] });
  }
  res.json({ ok: true });
});

app.post("/api/assets/events", requireAssetToken, async (req, res) => {
  const { type, severity, detail } = req.body;
  if (!type || !severity) return res.status(400).json({ error: "type and severity required" });
  await sqlite.execute({ sql: "INSERT INTO asset_events (asset_id, ts, type, severity, detail) VALUES (?, ?, ?, ?, ?)", args: [req.asset.asset_id, nowIso(), type, severity, detail || null] });
  res.json({ ok: true });
});

app.get("/api/dashboard/assets", requireUser, async (req, res) => {
  const userRes = await sqlite.execute({ sql: "SELECT project_id FROM users WHERE id = ?", args: [req.userId] });
  const user = userRes.rows[0];
  let rows;
  if (user.project_id) {
    const assetRes = await sqlite.execute({ sql: "SELECT * FROM assets WHERE project_id = ? ORDER BY created_at DESC", args: [user.project_id] });
    rows = assetRes.rows;
  } else {
    const assetRes = await sqlite.execute({ sql: "SELECT * FROM assets WHERE user_id = ? ORDER BY created_at DESC", args: [req.userId] });
    rows = assetRes.rows;
  }
  const now = Date.now();
  const assetsWithAlerts = await Promise.all(rows.map(async r => {
    const alertRes = await sqlite.execute({ sql: "SELECT COUNT(*) as count FROM asset_events WHERE asset_id = ? AND severity = 'high'", args: [r.asset_id] });
    return { ...r, online: r.last_seen && (now - new Date(r.last_seen).getTime()) < 90000, alert_count: alertRes.rows[0].count };
  }));
  res.json(assetsWithAlerts);
});

app.get("/api/dashboard/events", requireUser, async (req, res) => {
  const { asset_id } = req.query;
  let rowsRes;
  if (asset_id) {
    rowsRes = await sqlite.execute({ sql: `SELECT e.*, a.name as asset_name FROM asset_events e JOIN assets a ON e.asset_id = a.asset_id WHERE a.user_id = ? AND e.asset_id = ? ORDER BY e.id DESC LIMIT 50`, args: [req.userId, asset_id] });
  } else {
    rowsRes = await sqlite.execute({ sql: `SELECT e.*, a.name as asset_name FROM asset_events e JOIN assets a ON e.asset_id = a.asset_id WHERE a.user_id = ? ORDER BY e.id DESC LIMIT 10`, args: [req.userId] });
  }
  res.json(rowsRes.rows);
});

app.get("/api/dashboard/traffic", requireUser, async (req, res) => {
  const stats = await sqlite.execute("SELECT total_requests FROM traffic_stats WHERE id = 1");
  const total = stats.rows[0]?.total_requests || 0;
  res.json({ totalRequests: total, requestsPerMinute: Math.round(total / 10) });
});

app.post("/api/dashboard/cleanup", requireUser, async (req, res) => {
  await sqlite.batch([
    { sql: "DELETE FROM assets WHERE user_id = ?", args: [req.userId] },
    { sql: "DELETE FROM projects WHERE user_id = ?", args: [req.userId] }
  ]);
  res.json({ ok: true });
});

app.use(express.static(path.join(__dirname, "public")));
app.use((error, req, res, next) => { console.error(error); if (res.headersSent) return next(error); return res.status(500).json({ error: "Something went wrong." }); });
app.listen(port, () => console.log(`Running at http://localhost:${port}`));