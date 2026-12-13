"""Database, authentication, cryptographic helpers, and rate limiting for MK Trading Studio."""

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import threading
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ["DATA_DIR"]).resolve() if os.environ.get("DATA_DIR") else (BASE_DIR / "data")
DB_PATH = DATA_DIR / "studio.db"
SECRET_PATH = DATA_DIR / ".session_secret"

_DB_LOCK = threading.RLock()
_RATE_LOCK = threading.Lock()
_RATE_BUCKETS: dict[str, list[float]] = {}

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
TELEGRAM_RE = re.compile(r"^@?[a-zA-Z0-9_]{3,40}$")
PHONE_RE = re.compile(r"^\+?[0-9\-\s]{6,20}$")
TRX_RE = re.compile(r"^[a-zA-Z0-9_-]{4,40}$")


def now_ms() -> int:
    return int(time.time() * 1000)


def ensure_data_dir() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(DATA_DIR, 0o700)
    except OSError:
        pass


def get_session_secret() -> bytes:
    ensure_data_dir()
    if SECRET_PATH.exists():
        raw = SECRET_PATH.read_text(encoding="utf-8").strip()
        if len(raw) >= 32:
            return raw.encode("utf-8")
    secret = secrets.token_hex(32)
    SECRET_PATH.write_text(secret, encoding="utf-8")
    try:
        os.chmod(SECRET_PATH, 0o600)
    except OSError:
        pass
    return secret.encode("utf-8")


SESSION_SECRET = get_session_secret()


def get_conn() -> sqlite3.Connection:
    ensure_data_dir()
    conn = sqlite3.connect(str(DB_PATH), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=16384,
        r=8,
        p=1,
        dklen=32,
    )
    return f"scrypt${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, salt_hex, hash_hex = stored.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=16384,
            r=8,
            p=1,
            dklen=32,
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def hash_token(raw_token: str) -> str:
    return hmac.new(SESSION_SECRET, raw_token.encode("utf-8"), hashlib.sha256).hexdigest()


def check_rate_limit(key: str, max_attempts: int = 12, window_seconds: int = 60) -> bool:
    """Sliding window rate limiter. Returns True if allowed, False if exceeded."""
    now = time.monotonic()
    cutoff = now - window_seconds
    with _RATE_LOCK:
        bucket = [t for t in _RATE_BUCKETS.get(key, []) if t > cutoff]
        if len(bucket) >= max_attempts:
            _RATE_BUCKETS[key] = bucket
            return False
        bucket.append(now)
        _RATE_BUCKETS[key] = bucket
        return True


def init_db() -> None:
    with _DB_LOCK:
        conn = get_conn()
        try:
            conn.executescript(
                """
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

                CREATE INDEX IF NOT EXISTS idx_sessions_subject
                    ON sessions(subject_type, subject_id);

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
                """
            )

            # Migrate orders table if upgrading an existing DB
            existing_order_cols = {
                r["name"] for r in conn.execute("PRAGMA table_info(orders)").fetchall()
            }
            for col_name, col_def in (
                ("payment_method", "TEXT NOT NULL DEFAULT 'bkash'"),
                ("payment_number", "TEXT NOT NULL DEFAULT ''"),
                ("transaction_id", "TEXT NOT NULL DEFAULT ''"),
            ):
                if col_name not in existing_order_cols:
                    conn.execute(f"ALTER TABLE orders ADD COLUMN {col_name} {col_def}")

            # Seed default plans (prices intentionally left blank for admin to customize)
            default_plans = [
                ("15m", "১৫ মিনিট", "15 Minutes", 15, "", 1),
                ("1h", "১ ঘণ্টা", "1 Hour", 60, "", 2),
                ("1d", "১ দিন", "1 Day", 1440, "", 3),
                ("10d", "১০ দিন", "10 Days", 14400, "", 4),
                ("1m", "১ মাস", "1 Month", 43200, "", 5),
            ]
            for slug, title_bn, title_en, mins, price, order_idx in default_plans:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO plans
                        (slug, title_bn, title_en, duration_minutes, price_text, sort_order, is_active)
                    VALUES (?, ?, ?, ?, ?, ?, 1)
                    """,
                    (slug, title_bn, title_en, mins, price, order_idx),
                )

            # Seed native unified modules + AI web engines (playable inside studio)
            default_modules = [
                (
                    "live-signal",
                    "Live Signal Terminal",
                    "Interactive Candlestick Chart · OTC & Forex Live Signals · Telegram Alerts",
                    "native",
                    "native:live-signal",
                    "",
                    "Quantum AI Suite: Real-time candlestick visualizer with signal generator and countdown.",
                    1,
                    1,
                ),
                (
                    "ai-analyzer",
                    "AI Chart Analyzer",
                    "Screenshot Pattern Scanner · Multi-Timeframe Strategy Engine",
                    "native",
                    "native:ai-analyzer",
                    "",
                    "Quantum AI Suite: Upload chart screenshots for instant multi-step technical bias analysis.",
                    1,
                    2,
                ),
                (
                    "future-signals",
                    "Future Signal Schedule",
                    "Upcoming Timed Entry Matrix · Confidence & Pair Filter",
                    "native",
                    "native:future-signals",
                    "",
                    "Quantum AI Suite: Generate and copy upcoming scheduled signal entries in UTC+06:00.",
                    1,
                    3,
                ),
                (
                    "risk-manager",
                    "Risk & Lot Manager",
                    "Position Sizing · Martingale Planner · Capital Protection",
                    "native",
                    "native:risk-manager",
                    "",
                    "Quantum AI Suite: Calculate optimal trade size, max risk, and recovery steps safely.",
                    1,
                    4,
                ),
                (
                    "tws-live-ai",
                    "TWS Live AI Engine",
                    "23 OTC & Forex Markets · 120s Cooldown · Telegram Bot Sync",
                    "native",
                    "native:tws-live-ai",
                    "",
                    "Built-in TWS Live AI Signal Generator with OTC pairs & UTC+06:00 timing.",
                    1,
                    5,
                ),
                (
                    "botpro-ai",
                    "BotPro AI Terminal",
                    "Live Web AI Signal Engine · Direct In-Studio Player",
                    "remote",
                    "https://log-31botpro.edgeone.dev/",
                    "2twflampro-32",
                    "ওয়েবসাইটের ভেতরেই প্লে করুন অথবা কপি বাটন দিয়ে পাসওয়ার্ড ব্যবহার করুন।",
                    1,
                    6,
                ),
                (
                    "qxsignal-ai",
                    "QX Signal Bot AI",
                    "Quotex Signal AI Engine · Direct In-Studio Player",
                    "remote",
                    "https://mh9369671-lab.github.io/qxsignal_bot/",
                    "QX9812",
                    "ওয়েবসাইটের ভেতরেই প্লে করুন অথবা কপি বাটন দিয়ে পাসওয়ার্ড ব্যবহার করুন।",
                    1,
                    7,
                ),
                (
                    "trader01-ai",
                    "Trader01 AI Web",
                    "External Quantum Web AI · Direct In-Studio Player",
                    "remote",
                    "https://trader01.gt.tc/?i=1",
                    "",
                    "প্রিমিয়াম এক্সেস থাকাকালীন সরাসরি স্টুডিওর ভেতর থেকে ব্যবহার করুন।",
                    1,
                    8,
                ),
            ]
            for slug, name, sub, kind, src, pwd, hint, enabled, order_idx in default_modules:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO modules
                        (slug, name, subtitle, kind, source, access_password, hint, is_enabled, sort_order)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (slug, name, sub, kind, src, pwd, hint, enabled, order_idx),
                )

            default_settings = [
                ("brand_name", "APEX QUANTUM STUDIO"),
                ("admin_telegram", ""),
                ("studio_notice", ""),
                ("price_note", ""),
                ("bkash_number", ""),
                ("bkash_type", ""),
                ("nagad_number", ""),
                ("nagad_type", ""),
                ("payment_instruction", ""),
                ("popup_pre_enabled", "1"),
                ("popup_pre_badge", "স্বাগতম · OFFICIAL NOTICE"),
                ("popup_pre_title", "APEX QUANTUM STUDIO-তে স্বাগতম"),
                ("popup_pre_body", "প্রিমিয়াম AI ট্রেডিং সিগন্যাল ও টুলস ব্যবহার করতে অনুগ্রহ করে লগইন করুন অথবা নতুন অ্যাকাউন্ট তৈরি করুন।"),
                ("popup_pre_btn", "বুঝেছি ও এগিয়ে যান"),
                ("popup_pre_link", ""),
                ("popup_pre_link_text", "টেলিগ্রাম চ্যানেল"),
                ("popup_post_enabled", "1"),
                ("popup_post_badge", "VIP ACCESS · নির্দেশনা"),
                ("popup_post_title", "সফলভাবে লগইন সম্পন্ন হয়েছে!"),
                ("popup_post_body", "সকল AI বট ও পাসওয়ার্ড আনলক করতে আপনার পছন্দের প্যাকেজ সিলেক্ট করে অর্ডার সাবমিট করুন। এক্সেস চালু হলেই স্টুডিওর ভেতর থেকে সরাসরি সব AI চালাতে পারবেন।"),
                ("popup_post_btn", "শুরু করুন"),
                ("popup_post_link", ""),
                ("popup_post_link_text", "সাপোর্ট টেলিগ্রাম"),
                ("popup_version", "1"),
                ("telegram_api_base", "https://api.telegram.org"),
                ("signal_api_url", ""),
                ("signal_api_key", ""),
            ]
            for k, v in default_settings:
                conn.execute(
                    "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)",
                    (k, v),
                )
            conn.execute(
                "UPDATE settings SET value = 'APEX QUANTUM STUDIO' WHERE key = 'brand_name' AND value = 'MK TRADING STUDIO'"
            )

            conn.commit()
        finally:
            conn.close()


def log_audit(actor_type: str, actor_name: str, action: str, details: str = "", ip: str = "") -> None:
    with _DB_LOCK:
        conn = get_conn()
        try:
            conn.execute(
                """
                INSERT INTO audit_logs (actor_type, actor_name, action, details, ip_address, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (actor_type, actor_name, action, details[:500], ip[:64], now_ms()),
            )
            conn.commit()
        finally:
            conn.close()


def create_session(subject_type: str, subject_id: int, ip: str = "", ua: str = "", ttl_ms: int = 7 * 24 * 3600 * 1000) -> str:
    raw_token = secrets.token_urlsafe(32)
    t_hash = hash_token(raw_token)
    ts = now_ms()
    with _DB_LOCK:
        conn = get_conn()
        try:
            conn.execute(
                "DELETE FROM sessions WHERE expires_at < ?",
                (ts,),
            )
            conn.execute(
                """
                INSERT INTO sessions (token_hash, subject_type, subject_id, expires_at, created_at, ip_address, user_agent)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (t_hash, subject_type, subject_id, ts + ttl_ms, ts, ip[:64], ua[:200]),
            )
            conn.commit()
        finally:
            conn.close()
    return raw_token


def delete_session(raw_token: str) -> None:
    if not raw_token:
        return
    t_hash = hash_token(raw_token)
    with _DB_LOCK:
        conn = get_conn()
        try:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (t_hash,))
            conn.commit()
        finally:
            conn.close()


def invalidate_subject_sessions(subject_type: str, subject_id: int) -> None:
    with _DB_LOCK:
        conn = get_conn()
        try:
            conn.execute(
                "DELETE FROM sessions WHERE subject_type = ? AND subject_id = ?",
                (subject_type, subject_id),
            )
            conn.commit()
        finally:
            conn.close()


def get_session_user(raw_token: str) -> dict | None:
    if not raw_token:
        return None
    t_hash = hash_token(raw_token)
    ts = now_ms()
    with _DB_LOCK:
        conn = get_conn()
        try:
            row = conn.execute(
                """
                SELECT u.id, u.username, u.full_name, u.telegram_username,
                       u.is_banned, u.access_expires_at, u.created_at
                FROM sessions s
                JOIN users u ON u.id = s.subject_id
                WHERE s.token_hash = ? AND s.subject_type = 'user' AND s.expires_at > ?
                """,
                (t_hash, ts),
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()


def get_session_admin(raw_token: str) -> dict | None:
    if not raw_token:
        return None
    t_hash = hash_token(raw_token)
    ts = now_ms()
    with _DB_LOCK:
        conn = get_conn()
        try:
            row = conn.execute(
                """
                SELECT a.id, a.username, a.created_at
                FROM sessions s
                JOIN admins a ON a.id = s.subject_id
                WHERE s.token_hash = ? AND s.subject_type = 'admin' AND s.expires_at > ?
                """,
                (t_hash, ts),
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()


def get_settings() -> dict[str, str]:
    with _DB_LOCK:
        conn = get_conn()
        try:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
            return {r["key"]: r["value"] for r in rows}
        finally:
            conn.close()
