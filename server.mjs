/**
 * MK Trading Studio - Dual-Port Secure Server (Node.js built-in HTTP + SQLite)
 * Zero external npm dependencies. Uses the exact same SQLite schema & crypto format as server.py.
 */

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PUBLIC_DIR = path.join(__dirname, "public");
const ADMIN_DIR = path.join(__dirname, "admin");
const DATA_DIR = process.env.DATA_DIR ? path.resolve(process.env.DATA_DIR) : path.join(__dirname, "data");
const DB_PATH = path.join(DATA_DIR, "studio.db");
const SECRET_PATH = path.join(DATA_DIR, ".session_secret");

const RENDER_PORT = process.env.PORT ? Number(process.env.PORT) : 0;
const SINGLE_PORT = Boolean(RENDER_PORT || process.env.SINGLE_PORT === "1");
const HOST = process.env.HOST || "0.0.0.0";
const USER_HOST = process.env.USER_HOST || "127.0.0.1";
const USER_PORT = Number(process.env.USER_PORT || "3000");
const ADMIN_HOST = process.env.ADMIN_HOST || "127.0.0.1";
const ADMIN_PORT = Number(process.env.ADMIN_PORT || "3001");
const ADMIN_PATH = "/" + String(process.env.ADMIN_PATH || "admin").replace(/^\/+|\/+$/g, "");

const USER_COOKIE = "mk_user_session";
const ADMIN_COOKIE = "mk_admin_session";
const MAX_BODY_BYTES = 65536;

const USERNAME_RE = /^[a-zA-Z0-9_.-]{3,32}$/;
const TELEGRAM_RE = /^@?[a-zA-Z0-9_]{3,40}$/;
const PHONE_RE = /^\+?[0-9\-\s]{6,20}$/;
const TRX_RE = /^[a-zA-Z0-9_-]{4,40}$/;

const RATE_BUCKETS = new Map();

function nowMs() {
  return Date.now();
}

function ensureDataDir() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

function getSessionSecret() {
  ensureDataDir();
  if (fs.existsSync(SECRET_PATH)) {
    const raw = fs.readFileSync(SECRET_PATH, "utf8").trim();
    if (raw.length >= 32) return Buffer.from(raw, "utf8");
  }
  const secret = crypto.randomBytes(32).toString("hex");
  fs.writeFileSync(SECRET_PATH, secret, { encoding: "utf8", mode: 0o600 });
  return Buffer.from(secret, "utf8");
}

const SESSION_SECRET = getSessionSecret();

ensureDataDir();
const db = new DatabaseSync(DB_PATH);
db.exec("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;");

function initDb() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      full_name TEXT NOT NULL,
      telegram_username TEXT NOT NULL DEFAULT '',
      password_hash TEXT NOT NULL,
      is_banned INTEGER NOT NULL DEFAULT 0,
      access_expires_at INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      last_login_at INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS admins (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      last_login_at INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      subject_type TEXT NOT NULL,
      subject_id INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      ip_address TEXT NOT NULL DEFAULT '',
      user_agent TEXT NOT NULL DEFAULT ''
    );

    CREATE INDEX IF NOT EXISTS idx_sessions_subject ON sessions(subject_type, subject_id);

    CREATE TABLE IF NOT EXISTS plans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      slug TEXT UNIQUE NOT NULL,
      title_bn TEXT NOT NULL,
      title_en TEXT NOT NULL,
      duration_minutes INTEGER NOT NULL,
      price_text TEXT NOT NULL DEFAULT '',
      sort_order INTEGER NOT NULL DEFAULT 0,
      is_active INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS orders (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      plan_id INTEGER,
      plan_title TEXT NOT NULL,
      requested_minutes INTEGER NOT NULL,
      payment_method TEXT NOT NULL DEFAULT 'bkash',
      payment_number TEXT NOT NULL DEFAULT '',
      transaction_id TEXT NOT NULL DEFAULT '',
      telegram_username TEXT NOT NULL,
      user_count TEXT NOT NULL DEFAULT '1',
      note TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending',
      granted_minutes INTEGER NOT NULL DEFAULT 0,
      admin_note TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      processed_at INTEGER NOT NULL DEFAULT 0
    );

    CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id);
    CREATE INDEX IF NOT EXISTS idx_orders_status ON orders(status);

    CREATE TABLE IF NOT EXISTS modules (
      slug TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      subtitle TEXT NOT NULL,
      kind TEXT NOT NULL,
      source TEXT NOT NULL,
      access_password TEXT NOT NULL DEFAULT '',
      hint TEXT NOT NULL DEFAULT '',
      is_enabled INTEGER NOT NULL DEFAULT 1,
      sort_order INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      actor_type TEXT NOT NULL,
      actor_name TEXT NOT NULL,
      action TEXT NOT NULL,
      details TEXT NOT NULL DEFAULT '',
      ip_address TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS custom_apis (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      url TEXT NOT NULL,
      method TEXT NOT NULL DEFAULT 'GET',
      api_key TEXT NOT NULL DEFAULT '',
      description TEXT NOT NULL DEFAULT '',
      show_in_studio INTEGER NOT NULL DEFAULT 1,
      is_enabled INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL
    );
  `);

  const orderCols = new Set(db.prepare("PRAGMA table_info(orders)").all().map((c) => c.name));
  for (const [col, def] of [
    ["payment_method", "TEXT NOT NULL DEFAULT 'bkash'"],
    ["payment_number", "TEXT NOT NULL DEFAULT ''"],
    ["transaction_id", "TEXT NOT NULL DEFAULT ''"]
  ]) {
    if (!orderCols.has(col)) {
      db.exec(`ALTER TABLE orders ADD COLUMN ${col} ${def}`);
    }
  }

  const insertPlan = db.prepare(`
    INSERT OR IGNORE INTO plans (slug, title_bn, title_en, duration_minutes, price_text, sort_order, is_active)
    VALUES (?, ?, ?, ?, ?, ?, 1)
  `);
  for (const row of [
    ["15m", "১৫ মিনিট", "15 Minutes", 15, "", 1],
    ["1h", "১ ঘণ্টা", "1 Hour", 60, "", 2],
    ["1d", "১ দিন", "1 Day", 1440, "", 3],
    ["10d", "১০ দিন", "10 Days", 14400, "", 4],
    ["1m", "১ মাস", "1 Month", 43200, "", 5]
  ]) {
    insertPlan.run(...row);
  }

  const insertMod = db.prepare(`
    INSERT OR IGNORE INTO modules (slug, name, subtitle, kind, source, access_password, hint, is_enabled, sort_order)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  for (const row of [
    ["live-signal", "Live Signal Terminal", "Interactive Candlestick Chart · OTC & Forex Live Signals · Telegram Alerts", "native", "native:live-signal", "", "Quantum AI Suite: Real-time candlestick visualizer with signal generator and countdown.", 1, 1],
    ["ai-analyzer", "AI Chart Analyzer", "Screenshot Pattern Scanner · Multi-Timeframe Strategy Engine", "native", "native:ai-analyzer", "", "Quantum AI Suite: Upload chart screenshots for instant multi-step technical bias analysis.", 1, 2],
    ["future-signals", "Future Signal Schedule", "Upcoming Timed Entry Matrix · Confidence & Pair Filter", "native", "native:future-signals", "", "Quantum AI Suite: Generate and copy upcoming scheduled signal entries in UTC+06:00.", 1, 3],
    ["risk-manager", "Risk & Lot Manager", "Position Sizing · Martingale Planner · Capital Protection", "native", "native:risk-manager", "", "Quantum AI Suite: Calculate optimal trade size, max risk, and recovery steps safely.", 1, 4],
    ["tws-live-ai", "TWS Live AI Engine", "23 OTC & Forex Markets · 120s Cooldown · Telegram Bot Sync", "native", "native:tws-live-ai", "", "Built-in TWS Live AI Signal Generator with OTC pairs & UTC+06:00 timing.", 1, 5],
    ["botpro-ai", "BotPro AI Terminal", "Live Web AI Signal Engine · Direct In-Studio Player", "remote", "https://log-31botpro.edgeone.dev/", "2twflampro-32", "ওয়েবসাইটের ভেতরেই প্লে করুন অথবা কপি বাটন দিয়ে পাসওয়ার্ড ব্যবহার করুন।", 1, 6],
    ["qxsignal-ai", "QX Signal Bot AI", "Quotex Signal AI Engine · Direct In-Studio Player", "remote", "https://mh9369671-lab.github.io/qxsignal_bot/", "QX9812", "ওয়েবসাইটের ভেতরেই প্লে করুন অথবা কপি বাটন দিয়ে পাসওয়ার্ড ব্যবহার করুন।", 1, 7],
    ["trader01-ai", "Trader01 AI Web", "External Quantum Web AI · Direct In-Studio Player", "remote", "https://trader01.gt.tc/?i=1", "", "প্রিমিয়াম এক্সেস থাকাকালীন সরাসরি স্টুডিওর ভেতর থেকে ব্যবহার করুন।", 1, 8]
  ]) {
    insertMod.run(...row);
  }

  const insertSetting = db.prepare("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)");
  for (const [k, v] of [
    ["brand_name", "APEX QUANTUM STUDIO"],
    ["admin_telegram", ""],
    ["studio_notice", ""],
    ["price_note", ""],
    ["bkash_number", ""],
    ["bkash_type", ""],
    ["nagad_number", ""],
    ["nagad_type", ""],
    ["payment_instruction", ""],
    ["popup_pre_enabled", "1"],
    ["popup_pre_badge", "স্বাগতম · OFFICIAL NOTICE"],
    ["popup_pre_title", "APEX QUANTUM STUDIO-তে স্বাগতম"],
    ["popup_pre_body", "প্রিমিয়াম AI ট্রেডিং সিগন্যাল ও টুলস ব্যবহার করতে অনুগ্রহ করে লগইন করুন অথবা নতুন অ্যাকাউন্ট তৈরি করুন।"],
    ["popup_pre_btn", "বুঝেছি ও এগিয়ে যান"],
    ["popup_pre_link", ""],
    ["popup_pre_link_text", "টেলিগ্রাম চ্যানেল"],
    ["popup_post_enabled", "1"],
    ["popup_post_badge", "VIP ACCESS · নির্দেশনা"],
    ["popup_post_title", "সফলভাবে লগইন সম্পন্ন হয়েছে!"],
    ["popup_post_body", "সকল AI বট ও পাসওয়ার্ড আনলক করতে আপনার পছন্দের প্যাকেজ সিলেক্ট করে অর্ডার সাবমিট করুন। এক্সেস চালু হলেই স্টুডিওর ভেতর থেকে সরাসরি সব AI চালাতে পারবেন।"],
    ["popup_post_btn", "শুরু করুন"],
    ["popup_post_link", ""],
    ["popup_post_link_text", "সাপোর্ট টেলিগ্রাম"],
    ["popup_version", "1"],
    ["telegram_api_base", "https://api.telegram.org"],
    ["signal_api_url", ""],
    ["signal_api_key", ""]
  ]) {
    insertSetting.run(k, v);
  }
  db.prepare("UPDATE settings SET value = 'APEX QUANTUM STUDIO' WHERE key = 'brand_name' AND value = 'MK TRADING STUDIO'").run();
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const derived = crypto.scryptSync(Buffer.from(password, "utf8"), salt, 32, { N: 16384, r: 8, p: 1 });
  return `scrypt$${salt.toString("hex")}$${derived.toString("hex")}`;
}

function verifyPassword(password, stored) {
  try {
    const parts = String(stored).split("$");
    if (parts.length !== 3 || parts[0] !== "scrypt") return false;
    const salt = Buffer.from(parts[1], "hex");
    const expected = Buffer.from(parts[2], "hex");
    const actual = crypto.scryptSync(Buffer.from(password, "utf8"), salt, 32, { N: 16384, r: 8, p: 1 });
    return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

function hashToken(raw) {
  return crypto.createHmac("sha256", SESSION_SECRET).update(raw, "utf8").digest("hex");
}

function checkRateLimit(key, maxAttempts = 12, windowSeconds = 60) {
  const now = Date.now();
  const cutoff = now - windowSeconds * 1000;
  const bucket = (RATE_BUCKETS.get(key) || []).filter((t) => t > cutoff);
  if (bucket.length >= maxAttempts) {
    RATE_BUCKETS.set(key, bucket);
    return false;
  }
  bucket.push(now);
  RATE_BUCKETS.set(key, bucket);
  return true;
}

function logAudit(actorType, actorName, action, details = "", ip = "") {
  db.prepare(
    "INSERT INTO audit_logs (actor_type, actor_name, action, details, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?)"
  ).run(actorType, actorName, action, String(details).slice(0, 500), String(ip).slice(0, 64), nowMs());
}

function createSession(subjectType, subjectId, ip = "", ua = "", ttlMs = 7 * 24 * 3600 * 1000) {
  const raw = crypto.randomBytes(32).toString("base64url");
  const tHash = hashToken(raw);
  const ts = nowMs();
  db.prepare("DELETE FROM sessions WHERE expires_at < ?").run(ts);
  db.prepare(
    "INSERT INTO sessions (token_hash, subject_type, subject_id, expires_at, created_at, ip_address, user_agent) VALUES (?, ?, ?, ?, ?, ?, ?)"
  ).run(tHash, subjectType, subjectId, ts + ttlMs, ts, String(ip).slice(0, 64), String(ua).slice(0, 200));
  return raw;
}

function deleteSession(raw) {
  if (!raw) return;
  db.prepare("DELETE FROM sessions WHERE token_hash = ?").run(hashToken(raw));
}

function invalidateSubjectSessions(subjectType, subjectId) {
  db.prepare("DELETE FROM sessions WHERE subject_type = ? AND subject_id = ?").run(subjectType, subjectId);
}

function getSessionUser(raw) {
  if (!raw) return null;
  return db.prepare(`
    SELECT u.id, u.username, u.full_name, u.telegram_username,
           u.is_banned, u.access_expires_at, u.created_at
    FROM sessions s
    JOIN users u ON u.id = s.subject_id
    WHERE s.token_hash = ? AND s.subject_type = 'user' AND s.expires_at > ?
  `).get(hashToken(raw), nowMs()) || null;
}

function getSessionAdmin(raw) {
  if (!raw) return null;
  return db.prepare(`
    SELECT a.id, a.username, a.created_at
    FROM sessions s
    JOIN admins a ON a.id = s.subject_id
    WHERE s.token_hash = ? AND s.subject_type = 'admin' AND s.expires_at > ?
  `).get(hashToken(raw), nowMs()) || null;
}

function buildPopupPayload(settings, prefix) {
  return {
    enabled: settings[`${prefix}_enabled`] === "1",
    badge: settings[`${prefix}_badge`] || "",
    title: settings[`${prefix}_title`] || "",
    body: settings[`${prefix}_body`] || "",
    btn_text: settings[`${prefix}_btn`] || "OK",
    link_url: settings[`${prefix}_link`] || "",
    link_text: settings[`${prefix}_link_text`] || "",
    version: settings.popup_version || "1"
  };
}

function getSettings() {
  const rows = db.prepare("SELECT key, value FROM settings").all();
  const out = {};
  for (const r of rows) out[r.key] = r.value;
  return out;
}

function clientIp(req) {
  const fwd = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim();
  return fwd || req.socket?.remoteAddress || "unknown";
}

function isHttpsReq(req) {
  if (!req) return false;
  const proto = String(req.headers["x-forwarded-proto"] || "").toLowerCase();
  return proto === "https" || Boolean(req.socket?.encrypted);
}

function readCookie(req, name) {
  const raw = req.headers.cookie || "";
  for (const part of raw.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim();
    if (k === name) return decodeURIComponent(part.slice(eq + 1).trim());
  }
  return "";
}

function readJson(req) {
  return new Promise((resolve) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        req.destroy();
        resolve(null);
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        const str = chunks.length ? Buffer.concat(chunks).toString("utf8") : "{}";
        const parsed = JSON.parse(str);
        resolve(parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null);
      } catch {
        resolve(null);
      }
    });
    req.on("error", () => resolve(null));
  });
}

function sendJson(res, status, payload, cookieHeader = null) {
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": String(body.length),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store, no-cache, must-revalidate"
  };
  if (cookieHeader) headers["Set-Cookie"] = cookieHeader;
  res.writeHead(status, headers);
  res.end(body);
}

function sendHtmlFile(res, status, filePath) {
  if (!fs.existsSync(filePath)) {
    sendJson(res, 404, { error: "Not found" });
    return;
  }
  const data = fs.readFileSync(filePath);
  res.writeHead(status, {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Length": String(data.length),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store, no-cache, must-revalidate"
  });
  res.end(data);
}

function cookieStr(name, value, maxAge, req = null) {
  const sec = isHttpsReq(req) ? "; Secure" : "";
  return `${name}=${encodeURIComponent(value)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}${sec}`;
}

function calcDurationMs(valueRaw, unit) {
  const val = Number(valueRaw);
  if (!Number.isFinite(val) || val <= 0 || val > 36500) return null;
  const multipliers = {
    seconds: 1000,
    minutes: 60 * 1000,
    hours: 3600 * 1000,
    days: 86400 * 1000
  };
  const mult = multipliers[unit];
  if (!mult) return null;
  const ms = Math.round(val * mult);
  return ms >= 1000 ? ms : null;
}

// ==============================================================================
// USER SERVER (PORT 3000)
// ==============================================================================
async function handleUserRequest(req, res) {
  const urlPath = new URL(req.url || "/", "http://localhost").pathname;
  const ip = clientIp(req);
  const ua = String(req.headers["user-agent"] || "");

  if (req.method === "GET") {
    if (urlPath === "/" || urlPath === "/index.html") {
      sendHtmlFile(res, 200, path.join(PUBLIC_DIR, "index.html"));
      return;
    }

    if (urlPath === "/api/health") {
      sendJson(res, 200, { ok: true, server_now: nowMs() });
      return;
    }

    if (urlPath === "/api/public-config") {
      const settings = getSettings();
      const plans = db.prepare(
        "SELECT id, slug, title_bn, title_en, duration_minutes, price_text FROM plans WHERE is_active = 1 ORDER BY sort_order ASC, id ASC"
      ).all();
      sendJson(res, 200, {
        brand_name: settings.brand_name || "APEX QUANTUM STUDIO",
        admin_telegram: settings.admin_telegram || "",
        price_note: settings.price_note || "",
        popup_pre: buildPopupPayload(settings, "popup_pre"),
        plans
      });
      return;
    }

    if (urlPath === "/api/me") {
      const user = getSessionUser(readCookie(req, USER_COOKIE));
      if (!user) {
        sendJson(res, 401, { error: "Authentication required" });
        return;
      }
      const ts = nowMs();
      const active = !user.is_banned && user.access_expires_at > ts;
      const remainingMs = active ? Math.max(0, user.access_expires_at - ts) : 0;
      const settings = getSettings();
      const orders = db.prepare(`
        SELECT id, plan_title, requested_minutes, payment_method, payment_number,
               transaction_id, telegram_username, user_count, note, status,
               granted_minutes, admin_note, created_at, processed_at
        FROM orders WHERE user_id = ? ORDER BY id DESC LIMIT 15
      `).all(user.id);
      const plans = db.prepare(
        "SELECT id, slug, title_bn, title_en, duration_minutes, price_text FROM plans WHERE is_active = 1 ORDER BY sort_order ASC, id ASC"
      ).all();

      sendJson(res, 200, {
        user: {
          id: user.id,
          username: user.username,
          full_name: user.full_name,
          telegram_username: user.telegram_username,
          is_banned: Boolean(user.is_banned),
          access_expires_at: user.access_expires_at,
          has_active_access: active,
          remaining_ms: remainingMs
        },
        server_now: ts,
        brand_name: settings.brand_name || "APEX QUANTUM STUDIO",
        admin_telegram: settings.admin_telegram || "",
        studio_notice: settings.studio_notice || "",
        price_note: settings.price_note || "",
        popup_post: buildPopupPayload(settings, "popup_post"),
        api_config: {
          telegram_api_base: settings.telegram_api_base || "https://api.telegram.org",
          signal_api_url: settings.signal_api_url || ""
        },
        payment_info: {
          bkash_number: settings.bkash_number || "",
          bkash_type: settings.bkash_type || "",
          nagad_number: settings.nagad_number || "",
          nagad_type: settings.nagad_type || "",
          payment_instruction: settings.payment_instruction || ""
        },
        plans,
        orders
      });
      return;
    }

    if (urlPath === "/api/modules") {
      const user = getSessionUser(readCookie(req, USER_COOKIE));
      if (!user) {
        sendJson(res, 401, { error: "Authentication required" });
        return;
      }
      if (user.is_banned) {
        sendJson(res, 403, { error: "Account suspended", code: "BANNED" });
        return;
      }
      const ts = nowMs();
      if (user.access_expires_at <= ts) {
        sendJson(res, 403, { error: "Active subscription required", code: "NO_ACCESS" });
        return;
      }
      const rows = db.prepare(
        "SELECT slug, name, subtitle, kind, source, access_password, hint FROM modules WHERE is_enabled = 1 ORDER BY sort_order ASC"
      ).all();
      const modules = rows.map((r) => ({
        slug: r.slug,
        name: r.name,
        subtitle: r.subtitle,
        kind: r.kind,
        url: r.kind === "local" ? `/api/modules/${r.slug}/content` : r.source,
        access_password: r.access_password,
        hint: r.hint
      }));
      const customApis = db.prepare(
        "SELECT id, name, url, method, api_key, description FROM custom_apis WHERE is_enabled = 1 AND show_in_studio = 1 ORDER BY id ASC"
      ).all();
      sendJson(res, 200, { modules, custom_apis: customApis, access_expires_at: user.access_expires_at, server_now: ts });
      return;
    }

    sendJson(res, 404, { error: "Not found" });
    return;
  }

  if (req.method === "POST") {
    if (urlPath === "/api/register") {
      if (!checkRateLimit(`u_reg:${ip}`, 10, 300)) {
        sendJson(res, 429, { error: "অনেকবার চেষ্টা করা হয়েছে। কিছুক্ষণ পর আবার চেষ্টা করুন।" });
        return;
      }
      const data = await readJson(req);
      if (!data) { sendJson(res, 400, { error: "Invalid JSON body" }); return; }

      const username = String(data.username || "").trim().toLowerCase();
      const fullName = String(data.full_name || "").trim();
      let tg = String(data.telegram_username || "").trim();
      const password = String(data.password || "");

      if (!USERNAME_RE.test(username)) {
        sendJson(res, 400, { error: "ইউজারনেম ৩-৩২ অক্ষরের হতে হবে (a-z, 0-9, _, ., -)" });
        return;
      }
      if (fullName.length < 2 || fullName.length > 60) {
        sendJson(res, 400, { error: "সঠিক নাম লিখুন (২-৬০ অক্ষর)" });
        return;
      }
      if (tg && !TELEGRAM_RE.test(tg)) {
        sendJson(res, 400, { error: "সঠিক Telegram ইউজারনেম লিখুন (যেমন @username)" });
        return;
      }
      if (tg && !tg.startsWith("@")) tg = "@" + tg;
      if (password.length < 6 || password.length > 128) {
        sendJson(res, 400, { error: "পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে" });
        return;
      }

      const existing = db.prepare("SELECT id FROM users WHERE username = ?").get(username);
      if (existing) {
        sendJson(res, 409, { error: "এই ইউজারনেম আগে থেকেই আছে। অন্য নাম দিন বা লগইন করুন।" });
        return;
      }
      const ts = nowMs();
      const info = db.prepare(
        "INSERT INTO users (username, full_name, telegram_username, password_hash, created_at, last_login_at) VALUES (?, ?, ?, ?, ?, ?)"
      ).run(username, fullName, tg, hashPassword(password), ts, ts);
      const userId = Number(info.lastInsertRowid);
      const token = createSession("user", userId, ip, ua);
      logAudit("user", username, "REGISTER", `New account created (${tg || "no-tg"})`, ip);
      sendJson(res, 201, { ok: true, username }, cookieStr(USER_COOKIE, token, 7 * 24 * 3600, req));
      return;
    }

    if (urlPath === "/api/login") {
      if (!checkRateLimit(`u_login:${ip}`, 15, 120)) {
        sendJson(res, 429, { error: "অনেকবার ভুল চেষ্টা হয়েছে। ২ মিনিট পর আবার চেষ্টা করুন।" });
        return;
      }
      const data = await readJson(req);
      if (!data) { sendJson(res, 400, { error: "Invalid JSON body" }); return; }

      const username = String(data.username || "").trim().toLowerCase();
      const password = String(data.password || "");
      const row = db.prepare("SELECT id, username, password_hash, is_banned FROM users WHERE username = ?").get(username);
      if (!row || !verifyPassword(password, row.password_hash)) {
        logAudit("user", username || "unknown", "LOGIN_FAILED", "Invalid credentials", ip);
        sendJson(res, 401, { error: "ইউজারনেম বা পাসওয়ার্ড ভুল হয়েছে" });
        return;
      }
      if (row.is_banned) {
        sendJson(res, 403, { error: "আপনার অ্যাকাউন্টটি ব্লক করা হয়েছে। অ্যাডমিনের সাথে যোগাযোগ করুন।" });
        return;
      }
      db.prepare("UPDATE users SET last_login_at = ? WHERE id = ?").run(nowMs(), row.id);
      const token = createSession("user", row.id, ip, ua);
      logAudit("user", row.username, "LOGIN_OK", "User signed in", ip);
      sendJson(res, 200, { ok: true, username: row.username }, cookieStr(USER_COOKIE, token, 7 * 24 * 3600, req));
      return;
    }

    if (urlPath === "/api/logout") {
      deleteSession(readCookie(req, USER_COOKIE));
      sendJson(res, 200, { ok: true }, cookieStr(USER_COOKIE, "", 0, req));
      return;
    }

    if (urlPath === "/api/orders") {
      const user = getSessionUser(readCookie(req, USER_COOKIE));
      if (!user) { sendJson(res, 401, { error: "Authentication required" }); return; }
      if (user.is_banned) { sendJson(res, 403, { error: "Account suspended" }); return; }
      if (!checkRateLimit(`u_order:${user.id}`, 10, 300)) {
        sendJson(res, 429, { error: "কিছুক্ষণ পর আবার অর্ডার করুন।" });
        return;
      }
      const data = await readJson(req);
      if (!data) { sendJson(res, 400, { error: "Invalid JSON body" }); return; }

      const planId = Number.parseInt(data.plan_id, 10) || 0;
      const paymentMethod = String(data.payment_method || "bkash").trim().toLowerCase();
      if (!["bkash", "nagad", "telegram"].includes(paymentMethod)) {
        sendJson(res, 400, { error: "সঠিক পেমেন্ট মাধ্যম সিলেক্ট করুন (bKash / Nagad / Telegram)" });
        return;
      }
      const paymentNumber = String(data.payment_number || "").trim().slice(0, 30);
      const transactionId = String(data.transaction_id || "").trim().toUpperCase().slice(0, 40);
      let tg = String(data.telegram_username || "").trim();
      const userCount = String(data.user_count || "1").trim().slice(0, 30) || "1";
      const note = String(data.note || "").trim().slice(0, 300);

      const settings = getSettings();
      const hasBkash = Boolean((settings.bkash_number || "").trim());
      const hasNagad = Boolean((settings.nagad_number || "").trim());
      const methodConfigured = (paymentMethod === "bkash" && hasBkash) || (paymentMethod === "nagad" && hasNagad);

      if (paymentMethod === "bkash" || paymentMethod === "nagad") {
        if (methodConfigured) {
          if (!paymentNumber || !PHONE_RE.test(paymentNumber)) {
            sendJson(res, 400, { error: "যে নাম্বার থেকে টাকা পাঠিয়েছেন, সেই সঠিক মোবাইল নাম্বারটি দিন" });
            return;
          }
          if (!transactionId || !TRX_RE.test(transactionId)) {
            sendJson(res, 400, { error: "সঠিক Transaction ID (TrxID) লিখুন" });
            return;
          }
        } else {
          if (paymentNumber && !PHONE_RE.test(paymentNumber)) {
            sendJson(res, 400, { error: "সঠিক মোবাইল নাম্বার দিন" });
            return;
          }
          if (transactionId && !TRX_RE.test(transactionId)) {
            sendJson(res, 400, { error: "সঠিক Transaction ID (TrxID) দিন" });
            return;
          }
        }
      }

      if (!tg || !TELEGRAM_RE.test(tg)) {
        sendJson(res, 400, { error: "সঠিক Telegram ইউজারনেম দিন (যেমন @username)" });
        return;
      }
      if (!tg.startsWith("@")) tg = "@" + tg;

      const plan = db.prepare("SELECT id, title_bn, title_en, duration_minutes FROM plans WHERE id = ? AND is_active = 1").get(planId);
      if (!plan) {
        sendJson(res, 400, { error: "অনুগ্রহ করে একটি প্ল্যান সিলেক্ট করুন" });
        return;
      }
      const pendingCnt = db.prepare("SELECT COUNT(*) AS c FROM orders WHERE user_id = ? AND status = 'pending'").get(user.id).c;
      if (pendingCnt >= 3) {
        sendJson(res, 400, { error: "আপনার ইতিমধ্যে ৩টি পেন্ডিং অর্ডার আছে। অ্যাডমিনের অনুমোদনের জন্য অপেক্ষা করুন।" });
        return;
      }
      db.prepare("UPDATE users SET telegram_username = ? WHERE id = ?").run(tg, user.id);
      const info = db.prepare(`
        INSERT INTO orders (user_id, plan_id, plan_title, requested_minutes, payment_method, payment_number, transaction_id, telegram_username, user_count, note, status, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
      `).run(
        user.id,
        plan.id,
        `${plan.title_bn} (${plan.title_en})`,
        plan.duration_minutes,
        paymentMethod,
        paymentNumber,
        transactionId,
        tg,
        userCount,
        note,
        nowMs()
      );
      const orderId = Number(info.lastInsertRowid);
      logAudit("user", user.username, "ORDER_CREATED", `Order #${orderId} (${plan.title_en}) via ${paymentMethod} trx=${transactionId || "-"} tg=${tg}`, ip);
      sendJson(res, 201, { ok: true, order_id: orderId });
      return;
    }
  }

  sendJson(res, 404, { error: "Not found" });
}

// ==============================================================================
// ISOLATED ADMIN SERVER (PORT 3001)
// ==============================================================================
function adminCount() {
  return db.prepare("SELECT COUNT(*) AS c FROM admins").get().c;
}

async function handleAdminRequest(req, res) {
  const urlPath = new URL(req.url || "/", "http://localhost").pathname;
  const ip = clientIp(req);
  const ua = String(req.headers["user-agent"] || "");

  if (req.method === "GET") {
    if (
      urlPath === "/" ||
      urlPath === "/admin.html" ||
      urlPath === ADMIN_PATH ||
      urlPath === `${ADMIN_PATH}/` ||
      urlPath === `${ADMIN_PATH}.html`
    ) {
      sendHtmlFile(res, 200, path.join(ADMIN_DIR, "admin.html"));
      return;
    }

    if (urlPath === "/admin-api/status") {
      const needsSetup = adminCount() === 0;
      const admin = needsSetup ? null : getSessionAdmin(readCookie(req, ADMIN_COOKIE));
      sendJson(res, 200, {
        needs_setup: needsSetup,
        authenticated: Boolean(admin),
        admin,
        server_now: nowMs()
      });
      return;
    }

    if (urlPath === "/admin-api/dashboard") {
      const admin = getSessionAdmin(readCookie(req, ADMIN_COOKIE));
      if (!admin) { sendJson(res, 401, { error: "Admin login required" }); return; }
      const ts = nowMs();
      const users = db.prepare(`
        SELECT id, username, full_name, telegram_username, is_banned, access_expires_at, created_at, last_login_at
        FROM users ORDER BY id DESC
      `).all();
      const orders = db.prepare(`
        SELECT o.id, o.user_id, u.username, u.full_name, o.plan_title, o.requested_minutes,
               o.payment_method, o.payment_number, o.transaction_id, o.telegram_username,
               o.user_count, o.note, o.status, o.granted_minutes, o.admin_note, o.created_at, o.processed_at
        FROM orders o JOIN users u ON u.id = o.user_id
        ORDER BY CASE WHEN o.status = 'pending' THEN 0 ELSE 1 END, o.id DESC LIMIT 100
      `).all();
      const plans = db.prepare(
        "SELECT id, slug, title_bn, title_en, duration_minutes, price_text, is_active FROM plans ORDER BY sort_order ASC, id ASC"
      ).all();
      const modules = db.prepare(
        "SELECT slug, name, subtitle, kind, source, access_password, hint, is_enabled FROM modules ORDER BY sort_order ASC"
      ).all();
      const logs = db.prepare(
        "SELECT id, actor_type, actor_name, action, details, ip_address, created_at FROM audit_logs ORDER BY id DESC LIMIT 60"
      ).all();
      const customApis = db.prepare(
        "SELECT id, name, url, method, api_key, description, show_in_studio, is_enabled, created_at FROM custom_apis ORDER BY id DESC"
      ).all();
      const settings = getSettings();
      const activeUsers = users.filter((u) => !u.is_banned && u.access_expires_at > ts).length;
      const pendingOrders = orders.filter((o) => o.status === "pending").length;
      const proto = isHttpsReq(req) ? "https" : "http";
      const siteUrl = SINGLE_PORT && req.headers.host
        ? `${proto}://${req.headers.host}`
        : `http://${USER_HOST}:${USER_PORT}`;

      sendJson(res, 200, {
        server_now: ts,
        single_port: SINGLE_PORT,
        admin_path: ADMIN_PATH,
        stats: {
          total_users: users.length,
          active_users: activeUsers,
          pending_orders: pendingOrders,
          total_orders: orders.length
        },
        users,
        orders,
        plans,
        modules,
        custom_apis: customApis,
        settings,
        audit_logs: logs,
        user_site_url: siteUrl
      });
      return;
    }

    sendJson(res, 404, { error: "Not found" });
    return;
  }

  if (req.method === "POST") {
    if (urlPath === "/admin-api/setup") {
      if (adminCount() > 0) { sendJson(res, 403, { error: "Admin is already configured" }); return; }
      const data = await readJson(req);
      if (!data) { sendJson(res, 400, { error: "Invalid JSON body" }); return; }
      const username = String(data.username || "").trim().toLowerCase();
      const password = String(data.password || "");
      if (!USERNAME_RE.test(username)) {
        sendJson(res, 400, { error: "Username must be 3-32 chars (letters, digits, _, ., -)" });
        return;
      }
      if (password.length < 6 || password.length > 128) {
        sendJson(res, 400, { error: "Password must be at least 6 characters" });
        return;
      }
      const ts = nowMs();
      const info = db.prepare("INSERT INTO admins (username, password_hash, created_at, last_login_at) VALUES (?, ?, ?, ?)")
        .run(username, hashPassword(password), ts, ts);
      const token = createSession("admin", Number(info.lastInsertRowid), ip, ua);
      logAudit("admin", username, "ADMIN_SETUP", "Initial admin account created", ip);
      sendJson(res, 201, { ok: true, username }, cookieStr(ADMIN_COOKIE, token, 7 * 24 * 3600, req));
      return;
    }

    if (urlPath === "/admin-api/login") {
      if (!checkRateLimit(`a_login:${ip}`, 10, 120)) {
        sendJson(res, 429, { error: "Too many failed attempts. Wait 2 minutes." });
        return;
      }
      const data = await readJson(req);
      if (!data) { sendJson(res, 400, { error: "Invalid JSON body" }); return; }
      const username = String(data.username || "").trim().toLowerCase();
      const password = String(data.password || "");
      const row = db.prepare("SELECT id, username, password_hash FROM admins WHERE username = ?").get(username);
      if (!row || !verifyPassword(password, row.password_hash)) {
        logAudit("admin", username || "unknown", "ADMIN_LOGIN_FAIL", "Wrong credentials", ip);
        sendJson(res, 401, { error: "Invalid admin username or password" });
        return;
      }
      db.prepare("UPDATE admins SET last_login_at = ? WHERE id = ?").run(nowMs(), row.id);
      const token = createSession("admin", row.id, ip, ua);
      logAudit("admin", row.username, "ADMIN_LOGIN", "Admin signed in", ip);
      sendJson(res, 200, { ok: true, username: row.username }, cookieStr(ADMIN_COOKIE, token, 7 * 24 * 3600, req));
      return;
    }

    if (urlPath === "/admin-api/logout") {
      deleteSession(readCookie(req, ADMIN_COOKIE));
      sendJson(res, 200, { ok: true }, cookieStr(ADMIN_COOKIE, "", 0, req));
      return;
    }

    const admin = getSessionAdmin(readCookie(req, ADMIN_COOKIE));
    if (!admin) { sendJson(res, 401, { error: "Admin authentication required" }); return; }

    const data = await readJson(req);
    if (!data) { sendJson(res, 400, { error: "Invalid JSON body" }); return; }

    if (urlPath === "/admin-api/change-password") {
      const curPw = String(data.current_password || "");
      const newPw = String(data.new_password || "");
      if (newPw.length < 6 || newPw.length > 128) {
        sendJson(res, 400, { error: "New password must be at least 6 characters" });
        return;
      }
      const row = db.prepare("SELECT password_hash FROM admins WHERE id = ?").get(admin.id);
      if (!row || !verifyPassword(curPw, row.password_hash)) {
        sendJson(res, 401, { error: "Current password is incorrect" });
        return;
      }
      db.prepare("UPDATE admins SET password_hash = ? WHERE id = ?").run(hashPassword(newPw), admin.id);
      logAudit("admin", admin.username, "ADMIN_PW_CHANGE", "Admin password updated", ip);
      sendJson(res, 200, { ok: true });
      return;
    }

    if (urlPath === "/admin-api/orders/process") {
      const orderId = Number.parseInt(data.order_id, 10) || 0;
      const action = String(data.action || "").trim();
      const adminNote = String(data.admin_note || "").trim().slice(0, 300);
      if (!orderId) { sendJson(res, 400, { error: "Invalid order_id" }); return; }
      if (action !== "approve" && action !== "reject") { sendJson(res, 400, { error: "Invalid action" }); return; }
      const ts = nowMs();

      if (action === "reject") {
        const order = db.prepare("SELECT id FROM orders WHERE id = ?").get(orderId);
        if (!order) { sendJson(res, 404, { error: "Order not found" }); return; }
        db.prepare("UPDATE orders SET status = 'rejected', admin_note = ?, processed_at = ? WHERE id = ?").run(adminNote, ts, orderId);
        logAudit("admin", admin.username, "ORDER_REJECTED", `Order #${orderId} rejected`, ip);
        sendJson(res, 200, { ok: true });
        return;
      }

      const durationMs = calcDurationMs(data.duration_value, String(data.duration_unit || "minutes"));
      if (!durationMs) { sendJson(res, 400, { error: "Invalid duration value/unit" }); return; }
      const applyMode = String(data.apply_mode || "from_now");
      const grantedMinutes = Math.round((durationMs / 60000) * 100) / 100;

      const order = db.prepare("SELECT id, user_id FROM orders WHERE id = ?").get(orderId);
      if (!order) { sendJson(res, 404, { error: "Order not found" }); return; }
      const user = db.prepare("SELECT username, access_expires_at FROM users WHERE id = ?").get(order.user_id);
      if (!user) { sendJson(res, 404, { error: "User not found" }); return; }

      const base = applyMode === "add_existing" ? Math.max(ts, user.access_expires_at) : ts;
      const newExpiry = base + durationMs;
      db.prepare("UPDATE users SET access_expires_at = ?, is_banned = 0 WHERE id = ?").run(newExpiry, order.user_id);
      db.prepare("UPDATE orders SET status = 'approved', granted_minutes = ?, admin_note = ?, processed_at = ? WHERE id = ?")
        .run(grantedMinutes, adminNote, ts, orderId);
      logAudit("admin", admin.username, "ORDER_APPROVED", `Order #${orderId} for ${user.username} granted ${grantedMinutes} min (${applyMode})`, ip);
      sendJson(res, 200, { ok: true, access_expires_at: newExpiry });
      return;
    }

    if (urlPath === "/admin-api/users/grant") {
      const userId = Number.parseInt(data.user_id, 10) || 0;
      const mode = String(data.mode || "set_now");
      const ts = nowMs();
      const user = db.prepare("SELECT id, username, access_expires_at FROM users WHERE id = ?").get(userId);
      if (!user) { sendJson(res, 404, { error: "User not found" }); return; }

      let newExpiry = 0;
      let detail = "";
      if (mode === "revoke") {
        detail = `Access revoked for ${user.username}`;
      } else {
        const durationMs = calcDurationMs(data.duration_value, String(data.duration_unit || "minutes"));
        if (!durationMs) { sendJson(res, 400, { error: "Invalid duration value/unit" }); return; }
        const base = mode === "add_existing" ? Math.max(ts, user.access_expires_at) : ts;
        newExpiry = base + durationMs;
        detail = `Granted ${Math.round((durationMs / 60000) * 100) / 100} min (${mode}) to ${user.username}`;
      }
      db.prepare("UPDATE users SET access_expires_at = ? WHERE id = ?").run(newExpiry, userId);
      logAudit("admin", admin.username, "USER_ACCESS_UPDATE", detail, ip);
      sendJson(res, 200, { ok: true, access_expires_at: newExpiry });
      return;
    }

    if (urlPath === "/admin-api/users/ban") {
      const userId = Number.parseInt(data.user_id, 10) || 0;
      const banned = data.is_banned ? 1 : 0;
      const user = db.prepare("SELECT username FROM users WHERE id = ?").get(userId);
      if (!user) { sendJson(res, 404, { error: "User not found" }); return; }
      db.prepare("UPDATE users SET is_banned = ? WHERE id = ?").run(banned, userId);
      if (banned) invalidateSubjectSessions("user", userId);
      logAudit("admin", admin.username, "USER_BAN_TOGGLE", `${user.username} is_banned=${banned}`, ip);
      sendJson(res, 200, { ok: true });
      return;
    }

    if (urlPath === "/admin-api/users/reset-password") {
      const userId = Number.parseInt(data.user_id, 10) || 0;
      const newPw = String(data.new_password || "");
      if (newPw.length < 6 || newPw.length > 128) {
        sendJson(res, 400, { error: "Password must be at least 6 characters" });
        return;
      }
      const user = db.prepare("SELECT username FROM users WHERE id = ?").get(userId);
      if (!user) { sendJson(res, 404, { error: "User not found" }); return; }
      db.prepare("UPDATE users SET password_hash = ? WHERE id = ?").run(hashPassword(newPw), userId);
      invalidateSubjectSessions("user", userId);
      logAudit("admin", admin.username, "USER_PW_RESET", `Reset password for ${user.username}`, ip);
      sendJson(res, 200, { ok: true });
      return;
    }

    if (urlPath === "/admin-api/plans/update") {
      const plans = data.plans;
      if (!Array.isArray(plans)) { sendJson(res, 400, { error: "plans array required" }); return; }
      const stmt = db.prepare("UPDATE plans SET title_bn = ?, title_en = ?, duration_minutes = ?, price_text = ?, is_active = ? WHERE id = ?");
      for (const item of plans) {
        if (!item || typeof item !== "object") continue;
        stmt.run(
          String(item.title_bn || "").trim().slice(0, 60),
          String(item.title_en || "").trim().slice(0, 60),
          Math.max(1, Number.parseInt(item.duration_minutes, 10) || 1),
          String(item.price_text || "").trim().slice(0, 40),
          item.is_active !== false ? 1 : 0,
          Number.parseInt(item.id, 10) || 0
        );
      }
      logAudit("admin", admin.username, "PLANS_UPDATED", "Updated plan labels/prices", ip);
      sendJson(res, 200, { ok: true });
      return;
    }

    if (urlPath === "/admin-api/modules/update") {
      const modules = data.modules;
      if (!Array.isArray(modules)) { sendJson(res, 400, { error: "modules array required" }); return; }
      const getMod = db.prepare("SELECT kind, source FROM modules WHERE slug = ?");
      const updMod = db.prepare("UPDATE modules SET name = ?, subtitle = ?, source = ?, access_password = ?, hint = ?, is_enabled = ? WHERE slug = ?");
      for (const item of modules) {
        if (!item || typeof item !== "object") continue;
        const slug = String(item.slug || "").trim();
        const existing = getMod.get(slug);
        if (!existing) continue;
        let source = existing.source;
        if (existing.kind === "remote") {
          const cand = String(item.source || source).trim();
          if (cand.startsWith("https://") || cand.startsWith("http://")) source = cand.slice(0, 300);
        }
        updMod.run(
          String(item.name || "").trim().slice(0, 60) || slug,
          String(item.subtitle || "").trim().slice(0, 160),
          source,
          String(item.access_password || "").trim().slice(0, 120),
          String(item.hint || "").trim().slice(0, 300),
          item.is_enabled !== false ? 1 : 0,
          slug
        );
      }
      logAudit("admin", admin.username, "MODULES_UPDATED", "Updated modules & vault", ip);
      sendJson(res, 200, { ok: true });
      return;
    }

    if (urlPath === "/admin-api/modules/add") {
      const name = String(data.name || "").trim().slice(0, 60);
      const subtitle = String(data.subtitle || "").trim().slice(0, 160);
      const source = String(data.source || "").trim().slice(0, 300);
      const accessPassword = String(data.access_password || "").trim().slice(0, 120);
      const hint = String(data.hint || "").trim().slice(0, 300);
      if (!name || !(source.startsWith("https://") || source.startsWith("http://"))) {
        sendJson(res, 400, { error: "সঠিক নাম ও http/https লিংক দিন" });
        return;
      }
      const slugBase = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 24) || "ai-tool";
      const slug = `${slugBase}-${Date.now().toString(36).slice(-4)}`;
      const maxOrder = db.prepare("SELECT COALESCE(MAX(sort_order), 0) AS m FROM modules").get().m;
      db.prepare(
        "INSERT INTO modules (slug, name, subtitle, kind, source, access_password, hint, is_enabled, sort_order) VALUES (?, ?, ?, 'remote', ?, ?, ?, 1, ?)"
      ).run(slug, name, subtitle, source, accessPassword, hint, maxOrder + 1);
      logAudit("admin", admin.username, "MODULE_ADDED", `Added AI link ${name} (${slug})`, ip);
      sendJson(res, 201, { ok: true, slug });
      return;
    }

    if (urlPath === "/admin-api/modules/delete") {
      const slug = String(data.slug || "").trim();
      const mod = db.prepare("SELECT kind, name FROM modules WHERE slug = ?").get(slug);
      if (!mod) { sendJson(res, 404, { error: "Module not found" }); return; }
      if (mod.kind !== "remote") { sendJson(res, 400, { error: "বিল্ট-ইন AI টুল ডিলিট করা যাবে না, শুধু বন্ধ (disable) করা যাবে।" }); return; }
      db.prepare("DELETE FROM modules WHERE slug = ?").run(slug);
      logAudit("admin", admin.username, "MODULE_DELETED", `Deleted AI link ${mod.name} (${slug})`, ip);
      sendJson(res, 200, { ok: true });
      return;
    }

    if (urlPath === "/admin-api/apis/add") {
      const name = String(data.name || "").trim().slice(0, 80);
      const url = String(data.url || "").trim().slice(0, 400);
      const method = ["GET", "POST", "EMBED", "WEBHOOK"].includes(String(data.method || "").toUpperCase())
        ? String(data.method).toUpperCase()
        : "GET";
      const apiKey = String(data.api_key || "").trim().slice(0, 200);
      const description = String(data.description || "").trim().slice(0, 300);
      const showInStudio = data.show_in_studio !== false ? 1 : 0;
      if (!name || !(url.startsWith("https://") || url.startsWith("http://"))) {
        sendJson(res, 400, { error: "সঠিক API নাম এবং http/https URL দিন" });
        return;
      }
      const info = db.prepare(
        "INSERT INTO custom_apis (name, url, method, api_key, description, show_in_studio, is_enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?)"
      ).run(name, url, method, apiKey, description, showInStudio, nowMs());
      logAudit("admin", admin.username, "API_ADDED", `Added API ${name} (${method})`, ip);
      sendJson(res, 201, { ok: true, id: Number(info.lastInsertRowid) });
      return;
    }

    if (urlPath === "/admin-api/apis/update") {
      const id = Number.parseInt(data.id, 10) || 0;
      const name = String(data.name || "").trim().slice(0, 80);
      const url = String(data.url || "").trim().slice(0, 400);
      const method = ["GET", "POST", "EMBED", "WEBHOOK"].includes(String(data.method || "").toUpperCase())
        ? String(data.method).toUpperCase()
        : "GET";
      const apiKey = String(data.api_key || "").trim().slice(0, 200);
      const description = String(data.description || "").trim().slice(0, 300);
      const showInStudio = data.show_in_studio !== false ? 1 : 0;
      const isEnabled = data.is_enabled !== false ? 1 : 0;
      if (!id || !name || !(url.startsWith("https://") || url.startsWith("http://"))) {
        sendJson(res, 400, { error: "সঠিক API তথ্য ও http/https URL দিন" });
        return;
      }
      db.prepare(
        "UPDATE custom_apis SET name = ?, url = ?, method = ?, api_key = ?, description = ?, show_in_studio = ?, is_enabled = ? WHERE id = ?"
      ).run(name, url, method, apiKey, description, showInStudio, isEnabled, id);
      logAudit("admin", admin.username, "API_UPDATED", `Updated API #${id} (${name})`, ip);
      sendJson(res, 200, { ok: true });
      return;
    }

    if (urlPath === "/admin-api/apis/delete") {
      const id = Number.parseInt(data.id, 10) || 0;
      const row = db.prepare("SELECT name FROM custom_apis WHERE id = ?").get(id);
      if (!row) { sendJson(res, 404, { error: "API not found" }); return; }
      db.prepare("DELETE FROM custom_apis WHERE id = ?").run(id);
      logAudit("admin", admin.username, "API_DELETED", `Deleted API #${id} (${row.name})`, ip);
      sendJson(res, 200, { ok: true });
      return;
    }

    if (urlPath === "/admin-api/settings/update") {
      const allowed = new Set([
        "brand_name", "admin_telegram", "studio_notice", "price_note",
        "bkash_number", "bkash_type", "nagad_number", "nagad_type", "payment_instruction",
        "popup_pre_enabled", "popup_pre_badge", "popup_pre_title", "popup_pre_body",
        "popup_pre_btn", "popup_pre_link", "popup_pre_link_text",
        "popup_post_enabled", "popup_post_badge", "popup_post_title", "popup_post_body",
        "popup_post_btn", "popup_post_link", "popup_post_link_text",
        "telegram_api_base", "signal_api_url", "signal_api_key"
      ]);
      const stmt = db.prepare(
        "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
      );
      let touchedPopup = false;
      for (const k of allowed) {
        if (k in data) {
          const maxLen = k.endsWith("_body") ? 1500 : 300;
          let val = String(data[k] ?? "").trim().slice(0, maxLen);
          if (k === "popup_pre_enabled" || k === "popup_post_enabled") {
            val = (data[k] === true || data[k] === "1" || data[k] === 1) ? "1" : "0";
          }
          if (k === "telegram_api_base") {
            if (val && !(val.startsWith("https://") || val.startsWith("http://"))) continue;
            val = (val || "https://api.telegram.org").replace(/\/+$/, "");
          }
          if (k === "signal_api_url" && val && !(val.startsWith("https://") || val.startsWith("http://"))) {
            continue;
          }
          stmt.run(k, val);
          if (k.startsWith("popup_")) touchedPopup = true;
        }
      }
      if (touchedPopup) {
        stmt.run("popup_version", String(nowMs()));
      }
      logAudit("admin", admin.username, "SETTINGS_UPDATED", touchedPopup ? "Updated studio & popup settings" : "Updated studio settings", ip);
      sendJson(res, 200, { ok: true });
      return;
    }
  }

  sendJson(res, 404, { error: "Not found" });
}

initDb();

if (SINGLE_PORT) {
  const port = RENDER_PORT || USER_PORT;
  const server = http.createServer((req, res) => {
    const urlPath = new URL(req.url || "/", "http://localhost").pathname;
    const isAdminRoute =
      urlPath === ADMIN_PATH ||
      urlPath === `${ADMIN_PATH}/` ||
      urlPath === `${ADMIN_PATH}.html` ||
      urlPath.startsWith("/admin-api/");
    const handler = isAdminRoute ? handleAdminRequest : handleUserRequest;
    handler(req, res).catch((err) => {
      console.error("Server error:", err);
      if (!res.headersSent) sendJson(res, 500, { error: "Internal server error" });
    });
  });
  server.listen(port, HOST, () => {
    console.log(`[APEX QUANTUM STUDIO] Listening on http://${HOST}:${port}`);
    console.log(`[USER WEBSITE]        /`);
    console.log(`[ADMIN PANEL]         ${ADMIN_PATH}`);
  });
} else {
  const userServer = http.createServer((req, res) => {
    handleUserRequest(req, res).catch((err) => {
      console.error("User server error:", err);
      if (!res.headersSent) sendJson(res, 500, { error: "Internal server error" });
    });
  });

  const adminServer = http.createServer((req, res) => {
    handleAdminRequest(req, res).catch((err) => {
      console.error("Admin server error:", err);
      if (!res.headersSent) sendJson(res, 500, { error: "Internal server error" });
    });
  });

  userServer.listen(USER_PORT, USER_HOST, () => {
    console.log(`[USER WEBSITE]  http://${USER_HOST}:${USER_PORT}`);
  });

  adminServer.listen(ADMIN_PORT, ADMIN_HOST, () => {
    console.log(`[ADMIN PANEL]   http://${ADMIN_HOST}:${ADMIN_PORT}`);
  });
}
