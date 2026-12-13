"""MK Trading Studio - Dual-Port Secure Server (User Website + Isolated Admin Panel)."""

from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import threading
from urllib.parse import urlparse

import db

BASE_DIR = Path(__file__).resolve().parent
PUBLIC_DIR = BASE_DIR / "public"
ADMIN_DIR = BASE_DIR / "admin"
MODULES_DIR = BASE_DIR / "modules"

RENDER_PORT = int(os.environ["PORT"]) if os.environ.get("PORT") else 0
SINGLE_PORT = bool(RENDER_PORT or os.environ.get("SINGLE_PORT") == "1")
HOST = os.environ.get("HOST", "0.0.0.0")
USER_HOST = os.environ.get("USER_HOST", "127.0.0.1")
USER_PORT = int(os.environ.get("USER_PORT", "3000"))
ADMIN_HOST = os.environ.get("ADMIN_HOST", "127.0.0.1")
ADMIN_PORT = int(os.environ.get("ADMIN_PORT", "3001"))
ADMIN_PATH = "/" + os.environ.get("ADMIN_PATH", "admin").strip("/")

USER_COOKIE = "mk_user_session"
ADMIN_COOKIE = "mk_admin_session"
MAX_BODY_BYTES = 65536


def _client_ip(handler: BaseHTTPRequestHandler) -> str:
    fwd = (handler.headers.get("X-Forwarded-For", "") or "").split(",")[0].strip()
    return fwd or (handler.client_address[0] if handler.client_address else "unknown")


def _is_https(handler: BaseHTTPRequestHandler | None) -> bool:
    if not handler:
        return False
    return (handler.headers.get("X-Forwarded-Proto", "") or "").lower() == "https"


def _read_cookie(handler: BaseHTTPRequestHandler, name: str) -> str:
    raw = handler.headers.get("Cookie", "")
    if not raw:
        return ""
    c = SimpleCookie()
    try:
        c.load(raw)
    except Exception:
        return ""
    morsel = c.get(name)
    return morsel.value if morsel else ""


def _read_json(handler: BaseHTTPRequestHandler) -> dict | None:
    try:
        length = int(handler.headers.get("Content-Length", "0"))
    except ValueError:
        return None
    if length < 0 or length > MAX_BODY_BYTES:
        return None
    raw = handler.rfile.read(length) if length > 0 else b"{}"
    try:
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _send_common_headers(handler: BaseHTTPRequestHandler, content_type: str, extra_headers: dict[str, str] | None = None) -> None:
    handler.send_header("Content-Type", content_type)
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("X-Frame-Options", "SAMEORIGIN")
    handler.send_header("Referrer-Policy", "no-referrer")
    handler.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
    if extra_headers:
        for k, v in extra_headers.items():
            handler.send_header(k, v)


def _send_json(handler: BaseHTTPRequestHandler, status: int, payload: dict, cookie_header: str | None = None) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    extra = {"Content-Length": str(len(body))}
    if cookie_header:
        extra["Set-Cookie"] = cookie_header
    _send_common_headers(handler, "application/json; charset=utf-8", extra)
    handler.end_headers()
    handler.wfile.write(body)


def _send_html_file(handler: BaseHTTPRequestHandler, status: int, path: Path) -> None:
    if not path.is_file():
        _send_json(handler, 404, {"error": "Not found"})
        return
    data = path.read_bytes()
    handler.send_response(status)
    _send_common_headers(handler, "text/html; charset=utf-8", {"Content-Length": str(len(data))})
    handler.end_headers()
    handler.wfile.write(data)


def _cookie_str(name: str, value: str, max_age: int, handler: BaseHTTPRequestHandler | None = None) -> str:
    sec = "; Secure" if _is_https(handler) else ""
    return f"{name}={value}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}{sec}"


def _calc_duration_ms(value_raw, unit: str) -> int | None:
    try:
        val = float(value_raw)
    except (TypeError, ValueError):
        return None
    if val <= 0 or val > 36500:
        return None
    multipliers = {
        "seconds": 1000,
        "minutes": 60 * 1000,
        "hours": 3600 * 1000,
        "days": 86400 * 1000,
    }
    mult = multipliers.get(unit)
    if not mult:
        return None
    ms = int(round(val * mult))
    return ms if ms >= 1000 else None


def _build_popup_payload(settings: dict[str, str], prefix: str) -> dict:
    return {
        "enabled": settings.get(f"{prefix}_enabled", "0") == "1",
        "badge": settings.get(f"{prefix}_badge", ""),
        "title": settings.get(f"{prefix}_title", ""),
        "body": settings.get(f"{prefix}_body", ""),
        "btn_text": settings.get(f"{prefix}_btn", "OK") or "OK",
        "link_url": settings.get(f"{prefix}_link", ""),
        "link_text": settings.get(f"{prefix}_link_text", ""),
        "version": settings.get("popup_version", "1"),
    }


# ==============================================================================
# USER WEBSITE HTTP HANDLER (NO ADMIN ROUTES OR ADMIN CODE EXPOSED)
# ==============================================================================
class UserHandler(BaseHTTPRequestHandler):
    server_version = "MKStudio/2.0"

    def log_message(self, format: str, *args) -> None:
        pass

    def _current_user(self) -> dict | None:
        token = _read_cookie(self, USER_COOKIE)
        return db.get_session_user(token)

    def do_GET(self) -> None:
        path = urlparse(self.path).path

        if path in ("/", "/index.html"):
            _send_html_file(self, 200, PUBLIC_DIR / "index.html")
            return

        if path == "/api/health":
            _send_json(self, 200, {"ok": True, "server_now": db.now_ms()})
            return

        if path == "/api/public-config":
            settings = db.get_settings()
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    plans = [
                        dict(r)
                        for r in conn.execute(
                            """
                            SELECT id, slug, title_bn, title_en, duration_minutes, price_text
                            FROM plans
                            WHERE is_active = 1
                            ORDER BY sort_order ASC, id ASC
                            """
                        ).fetchall()
                    ]
                finally:
                    conn.close()
            _send_json(
                self,
                200,
                {
                    "brand_name": settings.get("brand_name", "APEX QUANTUM STUDIO"),
                    "admin_telegram": settings.get("admin_telegram", ""),
                    "price_note": settings.get("price_note", ""),
                    "popup_pre": _build_popup_payload(settings, "popup_pre"),
                    "plans": plans,
                },
            )
            return

        if path == "/api/me":
            user = self._current_user()
            if not user:
                _send_json(self, 401, {"error": "Authentication required"})
                return
            ts = db.now_ms()
            active = (not user["is_banned"]) and (user["access_expires_at"] > ts)
            remaining_ms = max(0, user["access_expires_at"] - ts) if active else 0
            settings = db.get_settings()
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    orders = [
                        dict(r)
                        for r in conn.execute(
                            """
                            SELECT id, plan_title, requested_minutes, payment_method,
                                   payment_number, transaction_id, telegram_username,
                                   user_count, note, status, granted_minutes, admin_note,
                                   created_at, processed_at
                            FROM orders
                            WHERE user_id = ?
                            ORDER BY id DESC
                            LIMIT 15
                            """,
                            (user["id"],),
                        ).fetchall()
                    ]
                    plans = [
                        dict(r)
                        for r in conn.execute(
                            """
                            SELECT id, slug, title_bn, title_en, duration_minutes, price_text
                            FROM plans
                            WHERE is_active = 1
                            ORDER BY sort_order ASC, id ASC
                            """
                        ).fetchall()
                    ]
                finally:
                    conn.close()
            _send_json(
                self,
                200,
                {
                    "user": {
                        "id": user["id"],
                        "username": user["username"],
                        "full_name": user["full_name"],
                        "telegram_username": user["telegram_username"],
                        "is_banned": bool(user["is_banned"]),
                        "access_expires_at": user["access_expires_at"],
                        "has_active_access": active,
                        "remaining_ms": remaining_ms,
                    },
                    "server_now": ts,
                    "brand_name": settings.get("brand_name", "APEX QUANTUM STUDIO"),
                    "admin_telegram": settings.get("admin_telegram", ""),
                    "studio_notice": settings.get("studio_notice", ""),
                    "price_note": settings.get("price_note", ""),
                    "popup_post": _build_popup_payload(settings, "popup_post"),
                    "api_config": {
                        "telegram_api_base": settings.get("telegram_api_base", "https://api.telegram.org"),
                        "signal_api_url": settings.get("signal_api_url", ""),
                    },
                    "payment_info": {
                        "bkash_number": settings.get("bkash_number", ""),
                        "bkash_type": settings.get("bkash_type", ""),
                        "nagad_number": settings.get("nagad_number", ""),
                        "nagad_type": settings.get("nagad_type", ""),
                        "payment_instruction": settings.get("payment_instruction", ""),
                    },
                    "plans": plans,
                    "orders": orders,
                },
            )
            return

        if path == "/api/modules":
            user = self._current_user()
            if not user:
                _send_json(self, 401, {"error": "Authentication required"})
                return
            if user["is_banned"]:
                _send_json(self, 403, {"error": "Account suspended", "code": "BANNED"})
                return
            ts = db.now_ms()
            if user["access_expires_at"] <= ts:
                _send_json(self, 403, {"error": "Active subscription required", "code": "NO_ACCESS"})
                return
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    rows = conn.execute(
                        """
                        SELECT slug, name, subtitle, kind, source, access_password, hint
                        FROM modules
                        WHERE is_enabled = 1
                        ORDER BY sort_order ASC
                        """
                    ).fetchall()
                    custom_apis = [
                        dict(r)
                        for r in conn.execute(
                            "SELECT id, name, url, method, api_key, description FROM custom_apis WHERE is_enabled = 1 AND show_in_studio = 1 ORDER BY id ASC"
                        ).fetchall()
                    ]
                finally:
                    conn.close()
            modules = []
            for r in rows:
                item = {
                    "slug": r["slug"],
                    "name": r["name"],
                    "subtitle": r["subtitle"],
                    "kind": r["kind"],
                    "url": f"/api/modules/{r['slug']}/content" if r["kind"] == "local" else r["source"],
                    "access_password": r["access_password"],
                    "hint": r["hint"],
                }
                modules.append(item)
            _send_json(
                self,
                200,
                {
                    "modules": modules,
                    "custom_apis": custom_apis,
                    "access_expires_at": user["access_expires_at"],
                    "server_now": ts,
                },
            )
            return

        if path.startswith("/api/modules/") and path.endswith("/content"):
            parts = path.strip("/").split("/")
            if len(parts) != 4:
                _send_json(self, 404, {"error": "Module not found"})
                return
            slug = parts[2]
            user = self._current_user()
            if not user:
                _send_json(self, 401, {"error": "Authentication required"})
                return
            if user["is_banned"] or user["access_expires_at"] <= db.now_ms():
                _send_json(self, 403, {"error": "Access expired or inactive"})
                return
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    mod = conn.execute(
                        "SELECT kind, source, is_enabled FROM modules WHERE slug = ?",
                        (slug,),
                    ).fetchone()
                finally:
                    conn.close()
            if not mod or not mod["is_enabled"] or mod["kind"] != "local":
                _send_json(self, 404, {"error": "Module not available"})
                return
            target = (MODULES_DIR / mod["source"]).resolve()
            if target.parent != MODULES_DIR.resolve() or not target.is_file():
                _send_json(self, 404, {"error": "Module file missing"})
                return
            _send_html_file(self, 200, target)
            return

        _send_json(self, 404, {"error": "Not found"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        ip = _client_ip(self)
        ua = self.headers.get("User-Agent", "")

        if path == "/api/register":
            if not db.check_rate_limit(f"u_reg:{ip}", max_attempts=10, window_seconds=300):
                _send_json(self, 429, {"error": "অনেকবার চেষ্টা করা হয়েছে। কিছুক্ষণ পর আবার চেষ্টা করুন।"})
                return
            data = _read_json(self)
            if not data:
                _send_json(self, 400, {"error": "Invalid JSON body"})
                return
            username = str(data.get("username", "")).strip().lower()
            full_name = str(data.get("full_name", "")).strip()
            tg = str(data.get("telegram_username", "")).strip()
            password = str(data.get("password", ""))

            if not db.USERNAME_RE.match(username):
                _send_json(self, 400, {"error": "ইউজারনেম ৩-৩২ অক্ষরের হতে হবে (a-z, 0-9, _, ., -)"})
                return
            if len(full_name) < 2 or len(full_name) > 60:
                _send_json(self, 400, {"error": "সঠিক নাম লিখুন (২-৬০ অক্ষর)"})
                return
            if tg and not db.TELEGRAM_RE.match(tg):
                _send_json(self, 400, {"error": "সঠিক Telegram ইউজারনেম লিখুন (যেমন @username)"})
                return
            if tg and not tg.startswith("@"):
                tg = "@" + tg
            if len(password) < 6 or len(password) > 128:
                _send_json(self, 400, {"error": "পাসওয়ার্ড কমপক্ষে ৬ অক্ষরের হতে হবে"})
                return

            pw_hash = db.hash_password(password)
            ts = db.now_ms()
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    existing = conn.execute(
                        "SELECT id FROM users WHERE username = ?",
                        (username,),
                    ).fetchone()
                    if existing:
                        _send_json(self, 409, {"error": "এই ইউজারনেম আগে থেকেই আছে। অন্য নাম দিন বা লগইন করুন।"})
                        return
                    cur = conn.execute(
                        """
                        INSERT INTO users (username, full_name, telegram_username, password_hash, created_at, last_login_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (username, full_name, tg, pw_hash, ts, ts),
                    )
                    user_id = cur.lastrowid
                    conn.commit()
                finally:
                    conn.close()

            token = db.create_session("user", user_id, ip, ua)
            db.log_audit("user", username, "REGISTER", f"New account created ({tg or 'no-tg'})", ip)
            _send_json(
                self,
                201,
                {"ok": True, "username": username},
                cookie_header=_cookie_str(USER_COOKIE, token, 7 * 24 * 3600, self),
            )
            return

        if path == "/api/login":
            if not db.check_rate_limit(f"u_login:{ip}", max_attempts=15, window_seconds=120):
                _send_json(self, 429, {"error": "অনেকবার ভুল চেষ্টা হয়েছে। ২ মিনিট পর আবার চেষ্টা করুন।"})
                return
            data = _read_json(self)
            if not data:
                _send_json(self, 400, {"error": "Invalid JSON body"})
                return
            username = str(data.get("username", "")).strip().lower()
            password = str(data.get("password", ""))
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    row = conn.execute(
                        "SELECT id, username, password_hash, is_banned FROM users WHERE username = ?",
                        (username,),
                    ).fetchone()
                finally:
                    conn.close()
            if not row or not db.verify_password(password, row["password_hash"]):
                db.log_audit("user", username or "unknown", "LOGIN_FAILED", "Invalid credentials", ip)
                _send_json(self, 401, {"error": "ইউজারনেম বা পাসওয়ার্ড ভুল হয়েছে"})
                return
            if row["is_banned"]:
                _send_json(self, 403, {"error": "আপনার অ্যাকাউন্টটি ব্লক করা হয়েছে। অ্যাডমিনের সাথে যোগাযোগ করুন।"})
                return
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (db.now_ms(), row["id"]))
                    conn.commit()
                finally:
                    conn.close()
            token = db.create_session("user", row["id"], ip, ua)
            db.log_audit("user", row["username"], "LOGIN_OK", "User signed in", ip)
            _send_json(
                self,
                200,
                {"ok": True, "username": row["username"]},
                cookie_header=_cookie_str(USER_COOKIE, token, 7 * 24 * 3600, self),
            )
            return

        if path == "/api/logout":
            token = _read_cookie(self, USER_COOKIE)
            db.delete_session(token)
            _send_json(
                self,
                200,
                {"ok": True},
                cookie_header=_cookie_str(USER_COOKIE, "", 0, self),
            )
            return

        if path == "/api/orders":
            user = self._current_user()
            if not user:
                _send_json(self, 401, {"error": "Authentication required"})
                return
            if user["is_banned"]:
                _send_json(self, 403, {"error": "Account suspended"})
                return
            if not db.check_rate_limit(f"u_order:{user['id']}", max_attempts=10, window_seconds=300):
                _send_json(self, 429, {"error": "কিছুক্ষণ পর আবার অর্ডার করুন।"})
                return
            data = _read_json(self)
            if not data:
                _send_json(self, 400, {"error": "Invalid JSON body"})
                return
            try:
                plan_id = int(data.get("plan_id", 0))
            except (TypeError, ValueError):
                plan_id = 0
            payment_method = str(data.get("payment_method", "bkash")).strip().lower()
            if payment_method not in ("bkash", "nagad", "telegram"):
                _send_json(self, 400, {"error": "সঠিক পেমেন্ট মাধ্যম সিলেক্ট করুন (bKash / Nagad / Telegram)"})
                return
            payment_number = str(data.get("payment_number", "")).strip()[:30]
            transaction_id = str(data.get("transaction_id", "")).strip().upper()[:40]
            tg = str(data.get("telegram_username", "")).strip()
            user_count = str(data.get("user_count", "1")).strip()[:30] or "1"
            note = str(data.get("note", "")).strip()[:300]

            settings = db.get_settings()
            has_bkash = bool(settings.get("bkash_number", "").strip())
            has_nagad = bool(settings.get("nagad_number", "").strip())
            method_configured = (payment_method == "bkash" and has_bkash) or (payment_method == "nagad" and has_nagad)

            if payment_method in ("bkash", "nagad"):
                if method_configured:
                    if not payment_number or not db.PHONE_RE.match(payment_number):
                        _send_json(self, 400, {"error": "যে নাম্বার থেকে টাকা পাঠিয়েছেন, সেই সঠিক মোবাইল নাম্বারটি দিন"})
                        return
                    if not transaction_id or not db.TRX_RE.match(transaction_id):
                        _send_json(self, 400, {"error": "সঠিক Transaction ID (TrxID) লিখুন"})
                        return
                else:
                    if payment_number and not db.PHONE_RE.match(payment_number):
                        _send_json(self, 400, {"error": "সঠিক মোবাইল নাম্বার দিন"})
                        return
                    if transaction_id and not db.TRX_RE.match(transaction_id):
                        _send_json(self, 400, {"error": "সঠিক Transaction ID (TrxID) দিন"})
                        return

            if not tg or not db.TELEGRAM_RE.match(tg):
                _send_json(self, 400, {"error": "সঠিক Telegram ইউজারনেম দিন (যেমন @username)"})
                return
            if not tg.startswith("@"):
                tg = "@" + tg

            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    plan = conn.execute(
                        "SELECT id, title_bn, title_en, duration_minutes FROM plans WHERE id = ? AND is_active = 1",
                        (plan_id,),
                    ).fetchone()
                    if not plan:
                        _send_json(self, 400, {"error": "অনুগ্রহ করে একটি প্ল্যান সিলেক্ট করুন"})
                        return
                    pending_cnt = conn.execute(
                        "SELECT COUNT(*) AS c FROM orders WHERE user_id = ? AND status = 'pending'",
                        (user["id"],),
                    ).fetchone()["c"]
                    if pending_cnt >= 3:
                        _send_json(self, 400, {"error": "আপনার ইতিমধ্যে ৩টি পেন্ডিং অর্ডার আছে। অ্যাডমিনের অনুমোদনের জন্য অপেক্ষা করুন।"})
                        return
                    conn.execute(
                        "UPDATE users SET telegram_username = ? WHERE id = ?",
                        (tg, user["id"]),
                    )
                    cur = conn.execute(
                        """
                        INSERT INTO orders (user_id, plan_id, plan_title, requested_minutes, payment_method, payment_number, transaction_id, telegram_username, user_count, note, status, created_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                        """,
                        (
                            user["id"],
                            plan["id"],
                            f"{plan['title_bn']} ({plan['title_en']})",
                            plan["duration_minutes"],
                            payment_method,
                            payment_number,
                            transaction_id,
                            tg,
                            user_count,
                            note,
                            db.now_ms(),
                        ),
                    )
                    order_id = cur.lastrowid
                    conn.commit()
                finally:
                    conn.close()
            db.log_audit("user", user["username"], "ORDER_CREATED", f"Order #{order_id} ({plan['title_en']}) via {payment_method} trx={transaction_id or '-'} tg={tg}", ip)
            _send_json(self, 201, {"ok": True, "order_id": order_id})
            return

        _send_json(self, 404, {"error": "Not found"})


# ==============================================================================
# ISOLATED ADMIN SERVER HANDLER (RUNS ON SEPARATE PORT & SEPARATE FILE)
# ==============================================================================
class AdminHandler(BaseHTTPRequestHandler):
    server_version = "MKAdmin/2.0"

    def log_message(self, format: str, *args) -> None:
        pass

    def _current_admin(self) -> dict | None:
        token = _read_cookie(self, ADMIN_COOKIE)
        return db.get_session_admin(token)

    def _admin_count(self) -> int:
        with db._DB_LOCK:
            conn = db.get_conn()
            try:
                return conn.execute("SELECT COUNT(*) AS c FROM admins").fetchone()["c"]
            finally:
                conn.close()

    def do_GET(self) -> None:
        path = urlparse(self.path).path

        if path in ("/", "/admin.html", ADMIN_PATH, f"{ADMIN_PATH}/", f"{ADMIN_PATH}.html"):
            _send_html_file(self, 200, ADMIN_DIR / "admin.html")
            return

        if path == "/admin-api/status":
            needs_setup = self._admin_count() == 0
            admin = None if needs_setup else self._current_admin()
            _send_json(
                self,
                200,
                {
                    "needs_setup": needs_setup,
                    "authenticated": bool(admin),
                    "admin": admin,
                    "server_now": db.now_ms(),
                },
            )
            return

        if path == "/admin-api/dashboard":
            admin = self._current_admin()
            if not admin:
                _send_json(self, 401, {"error": "Admin login required"})
                return
            ts = db.now_ms()
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    users = [
                        dict(r)
                        for r in conn.execute(
                            """
                            SELECT id, username, full_name, telegram_username, is_banned,
                                   access_expires_at, created_at, last_login_at
                            FROM users
                            ORDER BY id DESC
                            """
                        ).fetchall()
                    ]
                    orders = [
                        dict(r)
                        for r in conn.execute(
                            """
                            SELECT o.id, o.user_id, u.username, u.full_name, o.plan_title,
                                   o.requested_minutes, o.payment_method, o.payment_number,
                                   o.transaction_id, o.telegram_username, o.user_count,
                                   o.note, o.status, o.granted_minutes, o.admin_note,
                                   o.created_at, o.processed_at
                            FROM orders o
                            JOIN users u ON u.id = o.user_id
                            ORDER BY CASE WHEN o.status = 'pending' THEN 0 ELSE 1 END, o.id DESC
                            LIMIT 100
                            """
                        ).fetchall()
                    ]
                    plans = [
                        dict(r)
                        for r in conn.execute(
                            "SELECT id, slug, title_bn, title_en, duration_minutes, price_text, is_active FROM plans ORDER BY sort_order ASC, id ASC"
                        ).fetchall()
                    ]
                    modules = [
                        dict(r)
                        for r in conn.execute(
                            "SELECT slug, name, subtitle, kind, source, access_password, hint, is_enabled FROM modules ORDER BY sort_order ASC"
                        ).fetchall()
                    ]
                    logs = [
                        dict(r)
                        for r in conn.execute(
                            "SELECT id, actor_type, actor_name, action, details, ip_address, created_at FROM audit_logs ORDER BY id DESC LIMIT 60"
                        ).fetchall()
                    ]
                    custom_apis = [
                        dict(r)
                        for r in conn.execute(
                            "SELECT id, name, url, method, api_key, description, show_in_studio, is_enabled, created_at FROM custom_apis ORDER BY id DESC"
                        ).fetchall()
                    ]
                finally:
                    conn.close()

            settings = db.get_settings()
            active_users = sum(1 for u in users if (not u["is_banned"]) and u["access_expires_at"] > ts)
            pending_orders = sum(1 for o in orders if o["status"] == "pending")
            proto = "https" if _is_https(self) else "http"
            host_hdr = self.headers.get("Host", "")
            site_url = f"{proto}://{host_hdr}" if (SINGLE_PORT and host_hdr) else f"http://{USER_HOST}:{USER_PORT}"
            _send_json(
                self,
                200,
                {
                    "server_now": ts,
                    "single_port": SINGLE_PORT,
                    "admin_path": ADMIN_PATH,
                    "stats": {
                        "total_users": len(users),
                        "active_users": active_users,
                        "pending_orders": pending_orders,
                        "total_orders": len(orders),
                    },
                    "users": users,
                    "orders": orders,
                    "plans": plans,
                    "modules": modules,
                    "custom_apis": custom_apis,
                    "settings": settings,
                    "audit_logs": logs,
                    "user_site_url": site_url,
                },
            )
            return

        _send_json(self, 404, {"error": "Not found"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        ip = _client_ip(self)
        ua = self.headers.get("User-Agent", "")

        if path == "/admin-api/setup":
            if self._admin_count() > 0:
                _send_json(self, 403, {"error": "Admin is already configured"})
                return
            data = _read_json(self)
            if not data:
                _send_json(self, 400, {"error": "Invalid JSON body"})
                return
            username = str(data.get("username", "")).strip().lower()
            password = str(data.get("password", ""))
            if not db.USERNAME_RE.match(username):
                _send_json(self, 400, {"error": "Username must be 3-32 chars (letters, digits, _, ., -)"})
                return
            if len(password) < 6 or len(password) > 128:
                _send_json(self, 400, {"error": "Password must be at least 6 characters"})
                return
            pw_hash = db.hash_password(password)
            ts = db.now_ms()
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    if conn.execute("SELECT COUNT(*) AS c FROM admins").fetchone()["c"] > 0:
                        _send_json(self, 403, {"error": "Admin already configured"})
                        return
                    cur = conn.execute(
                        "INSERT INTO admins (username, password_hash, created_at, last_login_at) VALUES (?, ?, ?, ?)",
                        (username, pw_hash, ts, ts),
                    )
                    admin_id = cur.lastrowid
                    conn.commit()
                finally:
                    conn.close()
            token = db.create_session("admin", admin_id, ip, ua)
            db.log_audit("admin", username, "ADMIN_SETUP", "Initial admin account created", ip)
            _send_json(
                self,
                201,
                {"ok": True, "username": username},
                cookie_header=_cookie_str(ADMIN_COOKIE, token, 7 * 24 * 3600, self),
            )
            return

        if path == "/admin-api/login":
            if not db.check_rate_limit(f"a_login:{ip}", max_attempts=10, window_seconds=120):
                _send_json(self, 429, {"error": "Too many failed attempts. Wait 2 minutes."})
                return
            data = _read_json(self)
            if not data:
                _send_json(self, 400, {"error": "Invalid JSON body"})
                return
            username = str(data.get("username", "")).strip().lower()
            password = str(data.get("password", ""))
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    row = conn.execute(
                        "SELECT id, username, password_hash FROM admins WHERE username = ?",
                        (username,),
                    ).fetchone()
                finally:
                    conn.close()
            if not row or not db.verify_password(password, row["password_hash"]):
                db.log_audit("admin", username or "unknown", "ADMIN_LOGIN_FAIL", "Wrong credentials", ip)
                _send_json(self, 401, {"error": "Invalid admin username or password"})
                return
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    conn.execute("UPDATE admins SET last_login_at = ? WHERE id = ?", (db.now_ms(), row["id"]))
                    conn.commit()
                finally:
                    conn.close()
            token = db.create_session("admin", row["id"], ip, ua)
            db.log_audit("admin", row["username"], "ADMIN_LOGIN", "Admin signed in", ip)
            _send_json(
                self,
                200,
                {"ok": True, "username": row["username"]},
                cookie_header=_cookie_str(ADMIN_COOKIE, token, 7 * 24 * 3600, self),
            )
            return

        if path == "/admin-api/logout":
            token = _read_cookie(self, ADMIN_COOKIE)
            db.delete_session(token)
            _send_json(self, 200, {"ok": True}, cookie_header=_cookie_str(ADMIN_COOKIE, "", 0, self))
            return

        # All endpoints below require authenticated admin session
        admin = self._current_admin()
        if not admin:
            _send_json(self, 401, {"error": "Admin authentication required"})
            return

        data = _read_json(self)
        if data is None:
            _send_json(self, 400, {"error": "Invalid JSON body"})
            return

        if path == "/admin-api/change-password":
            cur_pw = str(data.get("current_password", ""))
            new_pw = str(data.get("new_password", ""))
            if len(new_pw) < 6 or len(new_pw) > 128:
                _send_json(self, 400, {"error": "New password must be at least 6 characters"})
                return
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    row = conn.execute("SELECT password_hash FROM admins WHERE id = ?", (admin["id"],)).fetchone()
                    if not row or not db.verify_password(cur_pw, row["password_hash"]):
                        _send_json(self, 401, {"error": "Current password is incorrect"})
                        return
                    conn.execute("UPDATE admins SET password_hash = ? WHERE id = ?", (db.hash_password(new_pw), admin["id"]))
                    conn.commit()
                finally:
                    conn.close()
            db.log_audit("admin", admin["username"], "ADMIN_PW_CHANGE", "Admin password updated", ip)
            _send_json(self, 200, {"ok": True})
            return

        if path == "/admin-api/orders/process":
            try:
                order_id = int(data.get("order_id", 0))
            except (TypeError, ValueError):
                _send_json(self, 400, {"error": "Invalid order_id"})
                return
            action = str(data.get("action", "")).strip()
            admin_note = str(data.get("admin_note", "")).strip()[:300]
            if action not in ("approve", "reject"):
                _send_json(self, 400, {"error": "Invalid action"})
                return

            ts = db.now_ms()
            if action == "reject":
                with db._DB_LOCK:
                    conn = db.get_conn()
                    try:
                        order = conn.execute("SELECT id, user_id, status FROM orders WHERE id = ?", (order_id,)).fetchone()
                        if not order:
                            _send_json(self, 404, {"error": "Order not found"})
                            return
                        conn.execute(
                            "UPDATE orders SET status = 'rejected', admin_note = ?, processed_at = ? WHERE id = ?",
                            (admin_note, ts, order_id),
                        )
                        conn.commit()
                    finally:
                        conn.close()
                db.log_audit("admin", admin["username"], "ORDER_REJECTED", f"Order #{order_id} rejected", ip)
                _send_json(self, 200, {"ok": True})
                return

            duration_ms = _calc_duration_ms(data.get("duration_value"), str(data.get("duration_unit", "minutes")))
            if not duration_ms:
                _send_json(self, 400, {"error": "Invalid duration value/unit"})
                return
            apply_mode = str(data.get("apply_mode", "from_now"))
            granted_minutes = round(duration_ms / 60000, 2)

            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    order = conn.execute("SELECT id, user_id FROM orders WHERE id = ?", (order_id,)).fetchone()
                    if not order:
                        _send_json(self, 404, {"error": "Order not found"})
                        return
                    user = conn.execute("SELECT username, access_expires_at FROM users WHERE id = ?", (order["user_id"],)).fetchone()
                    if not user:
                        _send_json(self, 404, {"error": "User not found"})
                        return
                    base = max(ts, user["access_expires_at"]) if apply_mode == "add_existing" else ts
                    new_expiry = base + duration_ms
                    conn.execute(
                        "UPDATE users SET access_expires_at = ?, is_banned = 0 WHERE id = ?",
                        (new_expiry, order["user_id"]),
                    )
                    conn.execute(
                        """
                        UPDATE orders
                        SET status = 'approved', granted_minutes = ?, admin_note = ?, processed_at = ?
                        WHERE id = ?
                        """,
                        (granted_minutes, admin_note, ts, order_id),
                    )
                    conn.commit()
                finally:
                    conn.close()
            db.log_audit(
                "admin",
                admin["username"],
                "ORDER_APPROVED",
                f"Order #{order_id} for {user['username']} granted {granted_minutes} min ({apply_mode})",
                ip,
            )
            _send_json(self, 200, {"ok": True, "access_expires_at": new_expiry})
            return

        if path == "/admin-api/users/grant":
            try:
                user_id = int(data.get("user_id", 0))
            except (TypeError, ValueError):
                _send_json(self, 400, {"error": "Invalid user_id"})
                return
            mode = str(data.get("mode", "set_now"))  # set_now, add_existing, revoke
            ts = db.now_ms()
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    user = conn.execute("SELECT id, username, access_expires_at FROM users WHERE id = ?", (user_id,)).fetchone()
                    if not user:
                        _send_json(self, 404, {"error": "User not found"})
                        return
                    if mode == "revoke":
                        new_expiry = 0
                        detail = f"Access revoked for {user['username']}"
                    else:
                        duration_ms = _calc_duration_ms(data.get("duration_value"), str(data.get("duration_unit", "minutes")))
                        if not duration_ms:
                            _send_json(self, 400, {"error": "Invalid duration value/unit"})
                            return
                        base = max(ts, user["access_expires_at"]) if mode == "add_existing" else ts
                        new_expiry = base + duration_ms
                        detail = f"Granted {round(duration_ms / 60000, 2)} min ({mode}) to {user['username']}"
                    conn.execute("UPDATE users SET access_expires_at = ? WHERE id = ?", (new_expiry, user_id))
                    conn.commit()
                finally:
                    conn.close()
            db.log_audit("admin", admin["username"], "USER_ACCESS_UPDATE", detail, ip)
            _send_json(self, 200, {"ok": True, "access_expires_at": new_expiry})
            return

        if path == "/admin-api/users/ban":
            try:
                user_id = int(data.get("user_id", 0))
            except (TypeError, ValueError):
                _send_json(self, 400, {"error": "Invalid user_id"})
                return
            banned = 1 if data.get("is_banned") else 0
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    user = conn.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
                    if not user:
                        _send_json(self, 404, {"error": "User not found"})
                        return
                    conn.execute("UPDATE users SET is_banned = ? WHERE id = ?", (banned, user_id))
                    conn.commit()
                finally:
                    conn.close()
            if banned:
                db.invalidate_subject_sessions("user", user_id)
            db.log_audit("admin", admin["username"], "USER_BAN_TOGGLE", f"{user['username']} is_banned={banned}", ip)
            _send_json(self, 200, {"ok": True})
            return

        if path == "/admin-api/users/reset-password":
            try:
                user_id = int(data.get("user_id", 0))
            except (TypeError, ValueError):
                _send_json(self, 400, {"error": "Invalid user_id"})
                return
            new_pw = str(data.get("new_password", ""))
            if len(new_pw) < 6 or len(new_pw) > 128:
                _send_json(self, 400, {"error": "Password must be at least 6 characters"})
                return
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    user = conn.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
                    if not user:
                        _send_json(self, 404, {"error": "User not found"})
                        return
                    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (db.hash_password(new_pw), user_id))
                    conn.commit()
                finally:
                    conn.close()
            db.invalidate_subject_sessions("user", user_id)
            db.log_audit("admin", admin["username"], "USER_PW_RESET", f"Reset password for {user['username']}", ip)
            _send_json(self, 200, {"ok": True})
            return

        if path == "/admin-api/plans/update":
            plans = data.get("plans")
            if not isinstance(plans, list):
                _send_json(self, 400, {"error": "plans array required"})
                return
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    for item in plans:
                        if not isinstance(item, dict):
                            continue
                        pid = int(item.get("id", 0))
                        title_bn = str(item.get("title_bn", "")).strip()[:60]
                        title_en = str(item.get("title_en", "")).strip()[:60]
                        mins = max(1, int(item.get("duration_minutes", 1)))
                        price_text = str(item.get("price_text", "")).strip()[:40]
                        is_active = 1 if item.get("is_active", True) else 0
                        conn.execute(
                            """
                            UPDATE plans
                            SET title_bn = ?, title_en = ?, duration_minutes = ?, price_text = ?, is_active = ?
                            WHERE id = ?
                            """,
                            (title_bn, title_en, mins, price_text, is_active, pid),
                        )
                    conn.commit()
                finally:
                    conn.close()
            db.log_audit("admin", admin["username"], "PLANS_UPDATED", "Updated plan labels/prices", ip)
            _send_json(self, 200, {"ok": True})
            return

        if path == "/admin-api/modules/update":
            modules = data.get("modules")
            if not isinstance(modules, list):
                _send_json(self, 400, {"error": "modules array required"})
                return
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    for item in modules:
                        if not isinstance(item, dict):
                            continue
                        slug = str(item.get("slug", "")).strip()
                        name = str(item.get("name", "")).strip()[:60]
                        subtitle = str(item.get("subtitle", "")).strip()[:160]
                        access_password = str(item.get("access_password", "")).strip()[:120]
                        hint = str(item.get("hint", "")).strip()[:300]
                        is_enabled = 1 if item.get("is_enabled", True) else 0
                        existing = conn.execute("SELECT kind, source FROM modules WHERE slug = ?", (slug,)).fetchone()
                        if not existing:
                            continue
                        source = existing["source"]
                        if existing["kind"] == "remote":
                            cand = str(item.get("source", source)).strip()
                            if cand.startswith("https://") or cand.startswith("http://"):
                                source = cand[:300]
                        conn.execute(
                            """
                            UPDATE modules
                            SET name = ?, subtitle = ?, source = ?, access_password = ?, hint = ?, is_enabled = ?
                            WHERE slug = ?
                            """,
                            (name or slug, subtitle, source, access_password, hint, is_enabled, slug),
                        )
                    conn.commit()
                finally:
                    conn.close()
            db.log_audit("admin", admin["username"], "MODULES_UPDATED", "Updated modules & website password vault", ip)
            _send_json(self, 200, {"ok": True})
            return

        if path == "/admin-api/modules/add":
            name = str(data.get("name", "")).strip()[:60]
            subtitle = str(data.get("subtitle", "")).strip()[:160]
            source = str(data.get("source", "")).strip()[:300]
            access_password = str(data.get("access_password", "")).strip()[:120]
            hint = str(data.get("hint", "")).strip()[:300]
            if not name or not (source.startswith("https://") or source.startswith("http://")):
                _send_json(self, 400, {"error": "সঠিক নাম ও http/https লিংক দিন"})
                return
            import re as _re
            slug_base = _re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:24] or "ai-tool"
            slug = f"{slug_base}-{db.now_ms() % 100000}"
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    max_order = conn.execute("SELECT COALESCE(MAX(sort_order), 0) AS m FROM modules").fetchone()["m"]
                    conn.execute(
                        "INSERT INTO modules (slug, name, subtitle, kind, source, access_password, hint, is_enabled, sort_order) VALUES (?, ?, ?, 'remote', ?, ?, ?, 1, ?)",
                        (slug, name, subtitle, source, access_password, hint, max_order + 1),
                    )
                    conn.commit()
                finally:
                    conn.close()
            db.log_audit("admin", admin["username"], "MODULE_ADDED", f"Added AI link {name} ({slug})", ip)
            _send_json(self, 201, {"ok": True, "slug": slug})
            return

        if path == "/admin-api/modules/delete":
            slug = str(data.get("slug", "")).strip()
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    mod = conn.execute("SELECT kind, name FROM modules WHERE slug = ?", (slug,)).fetchone()
                    if not mod:
                        _send_json(self, 404, {"error": "Module not found"})
                        return
                    if mod["kind"] != "remote":
                        _send_json(self, 400, {"error": "বিল্ট-ইন AI টুল ডিলিট করা যাবে না, শুধু বন্ধ (disable) করা যাবে।"})
                        return
                    conn.execute("DELETE FROM modules WHERE slug = ?", (slug,))
                    conn.commit()
                finally:
                    conn.close()
            db.log_audit("admin", admin["username"], "MODULE_DELETED", f"Deleted AI link {mod['name']} ({slug})", ip)
            _send_json(self, 200, {"ok": True})
            return

        if path == "/admin-api/apis/add":
            name = str(data.get("name", "")).strip()[:80]
            url = str(data.get("url", "")).strip()[:400]
            method_raw = str(data.get("method", "GET")).upper()
            method = method_raw if method_raw in ("GET", "POST", "EMBED", "WEBHOOK") else "GET"
            api_key = str(data.get("api_key", "")).strip()[:200]
            description = str(data.get("description", "")).strip()[:300]
            show_in_studio = 1 if data.get("show_in_studio", True) else 0
            if not name or not (url.startswith("https://") or url.startswith("http://")):
                _send_json(self, 400, {"error": "সঠিক API নাম এবং http/https URL দিন"})
                return
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    cur = conn.execute(
                        "INSERT INTO custom_apis (name, url, method, api_key, description, show_in_studio, is_enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?)",
                        (name, url, method, api_key, description, show_in_studio, db.now_ms()),
                    )
                    api_id = cur.lastrowid
                    conn.commit()
                finally:
                    conn.close()
            db.log_audit("admin", admin["username"], "API_ADDED", f"Added API {name} ({method})", ip)
            _send_json(self, 201, {"ok": True, "id": api_id})
            return

        if path == "/admin-api/apis/update":
            try:
                api_id = int(data.get("id", 0))
            except (TypeError, ValueError):
                api_id = 0
            name = str(data.get("name", "")).strip()[:80]
            url = str(data.get("url", "")).strip()[:400]
            method_raw = str(data.get("method", "GET")).upper()
            method = method_raw if method_raw in ("GET", "POST", "EMBED", "WEBHOOK") else "GET"
            api_key = str(data.get("api_key", "")).strip()[:200]
            description = str(data.get("description", "")).strip()[:300]
            show_in_studio = 1 if data.get("show_in_studio", True) else 0
            is_enabled = 1 if data.get("is_enabled", True) else 0
            if not api_id or not name or not (url.startswith("https://") or url.startswith("http://")):
                _send_json(self, 400, {"error": "সঠিক API তথ্য ও http/https URL দিন"})
                return
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    conn.execute(
                        "UPDATE custom_apis SET name = ?, url = ?, method = ?, api_key = ?, description = ?, show_in_studio = ?, is_enabled = ? WHERE id = ?",
                        (name, url, method, api_key, description, show_in_studio, is_enabled, api_id),
                    )
                    conn.commit()
                finally:
                    conn.close()
            db.log_audit("admin", admin["username"], "API_UPDATED", f"Updated API #{api_id} ({name})", ip)
            _send_json(self, 200, {"ok": True})
            return

        if path == "/admin-api/apis/delete":
            try:
                api_id = int(data.get("id", 0))
            except (TypeError, ValueError):
                api_id = 0
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    row = conn.execute("SELECT name FROM custom_apis WHERE id = ?", (api_id,)).fetchone()
                    if not row:
                        _send_json(self, 404, {"error": "API not found"})
                        return
                    conn.execute("DELETE FROM custom_apis WHERE id = ?", (api_id,))
                    conn.commit()
                finally:
                    conn.close()
            db.log_audit("admin", admin["username"], "API_DELETED", f"Deleted API #{api_id} ({row['name']})", ip)
            _send_json(self, 200, {"ok": True})
            return

        if path == "/admin-api/settings/update":
            allowed_keys = (
                "brand_name",
                "admin_telegram",
                "studio_notice",
                "price_note",
                "bkash_number",
                "bkash_type",
                "nagad_number",
                "nagad_type",
                "payment_instruction",
                "popup_pre_enabled",
                "popup_pre_badge",
                "popup_pre_title",
                "popup_pre_body",
                "popup_pre_btn",
                "popup_pre_link",
                "popup_pre_link_text",
                "popup_post_enabled",
                "popup_post_badge",
                "popup_post_title",
                "popup_post_body",
                "popup_post_btn",
                "popup_post_link",
                "popup_post_link_text",
                "telegram_api_base",
                "signal_api_url",
                "signal_api_key",
            )
            touched_popup = False
            with db._DB_LOCK:
                conn = db.get_conn()
                try:
                    for k in allowed_keys:
                        if k in data:
                            max_len = 1500 if k.endswith("_body") else 300
                            raw_v = data[k]
                            if k in ("popup_pre_enabled", "popup_post_enabled"):
                                val = "1" if raw_v in (True, "1", 1, "true") else "0"
                            else:
                                val = str(raw_v if raw_v is not None else "").strip()[:max_len]
                            if k == "telegram_api_base":
                                if val and not (val.startswith("https://") or val.startswith("http://")):
                                    continue
                                val = (val or "https://api.telegram.org").rstrip("/")
                            if k == "signal_api_url" and val and not (val.startswith("https://") or val.startswith("http://")):
                                continue
                            conn.execute(
                                "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                                (k, val),
                            )
                            if k.startswith("popup_"):
                                touched_popup = True
                    if touched_popup:
                        conn.execute(
                            "INSERT INTO settings (key, value) VALUES ('popup_version', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                            (str(db.now_ms()),),
                        )
                    conn.commit()
                finally:
                    conn.close()
            db.log_audit("admin", admin["username"], "SETTINGS_UPDATED", "Updated studio & popup settings", ip)
            _send_json(self, 200, {"ok": True})
            return

        _send_json(self, 404, {"error": "Not found"})


class UnifiedSinglePortHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        pass

    def _delegate(self, method: str) -> None:
        path = urlparse(self.path).path
        is_admin = (
            path in (ADMIN_PATH, f"{ADMIN_PATH}/", f"{ADMIN_PATH}.html")
            or path.startswith("/admin-api/")
        )
        cls = AdminHandler if is_admin else UserHandler
        self.__class__ = cls
        getattr(self, f"do_{method}")()

    def do_GET(self) -> None:
        self._delegate("GET")

    def do_POST(self) -> None:
        self._delegate("POST")


def main() -> None:
    db.init_db()

    if SINGLE_PORT:
        port = RENDER_PORT or USER_PORT
        server = ThreadingHTTPServer((HOST, port), UnifiedSinglePortHandler)
        print("=" * 60)
        print(f"  APEX QUANTUM STUDIO — Single-Port Hosting (http://{HOST}:{port})")
        print(f"  [USER WEBSITE]  /")
        print(f"  [ADMIN PANEL]   {ADMIN_PATH}")
        print("=" * 60)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down server...")
            server.shutdown()
        return

    user_server = ThreadingHTTPServer((USER_HOST, USER_PORT), UserHandler)
    admin_server = ThreadingHTTPServer((ADMIN_HOST, ADMIN_PORT), AdminHandler)

    t_user = threading.Thread(target=user_server.serve_forever, daemon=True)
    t_admin = threading.Thread(target=admin_server.serve_forever, daemon=True)
    t_user.start()
    t_admin.start()

    print("=" * 60)
    print("  APEX QUANTUM STUDIO — Dual-Server Security Architecture")
    print("=" * 60)
    print(f"  [USER WEBSITE]  http://{USER_HOST}:{USER_PORT}")
    print(f"  [ADMIN PANEL]   http://{ADMIN_HOST}:{ADMIN_PORT}  (Isolated)")
    print("=" * 60)
    print("  Press Ctrl+C to stop both servers.")

    try:
        while t_user.is_alive() and t_admin.is_alive():
            t_user.join(timeout=1.0)
            t_admin.join(timeout=1.0)
    except KeyboardInterrupt:
        print("\nShutting down servers...")
        user_server.shutdown()
        admin_server.shutdown()


if __name__ == "__main__":
    main()
