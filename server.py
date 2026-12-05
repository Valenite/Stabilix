import base64
import hashlib
import hmac
import http.server
import json
import mimetypes
import os
import queue
import re
import secrets
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import urllib.parse
from datetime import datetime, timezone

import qr_gen

IS_VERCEL = bool(os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"))
PORT = int(os.environ.get("PORT", "8080"))
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(tempfile.gettempdir(), "neuro_stabilizer.db") if IS_VERCEL else os.path.join(BASE_DIR, "neuro_stabilizer.db")
LOG_PATH = os.path.join(tempfile.gettempdir(), "server.log") if IS_VERCEL else os.path.join(BASE_DIR, "server.log")
DEVICE_API_KEY = os.environ.get("NS_DEVICE_API_KEY", "ns_dev_demo_key_2026")
ADMIN_PASSCODE = os.environ.get("NS_ADMIN_PASS", "NS-ADMIN-2026")
SESSION_SECRET = os.environ.get("NS_SESSION_SECRET", "ns_stateless_hmac_key_2026_v1").encode("utf-8")
_DB_READY = False
_DB_INIT_LOCK = threading.Lock()


def _ensure_stdio():
    """Ensure stdout/stderr are writable when launched via pythonw.exe without a console."""
    if sys.stdout is None or sys.stderr is None:
        log_f = open(LOG_PATH, "a", encoding="utf-8", buffering=1)
        if sys.stdout is None:
            sys.stdout = log_f
        if sys.stderr is None:
            sys.stderr = log_f


def get_lan_ip() -> str:
    """Best-effort detection of the laptop's active local network IPv4 address."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.2)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    return "127.0.0.1"

# Battery thresholds
BATTERY_LOW_PCT = 20      # warn
BATTERY_CRITICAL_PCT = 10 # critical alert

# In-memory session store and SSE subscribers
SESSIONS = {}
SSE_CLIENTS = []
SSE_LOCK = threading.Lock()
DB_LOCK = threading.Lock()

# Track last broadcasted battery level per device to avoid spam
_LAST_BATTERY = {}


def get_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def hash_pw(pw: str) -> str:
    return hashlib.sha256(pw.encode("utf-8")).hexdigest()


def make_initials(name: str) -> str:
    parts = name.strip().split()
    if len(parts) >= 2:
        return (parts[0][0] + parts[-1][0]).upper()
    return name[:2].upper() if name else "??"


def sign_session_token(user: dict) -> str:
    """Create a stateless HMAC-signed session token so auth persists across serverless instances."""
    payload = json.dumps(user, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
    sig = hmac.new(SESSION_SECRET, b64.encode("ascii"), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{b64}.{sig_b64}"


def verify_session_token(token: str):
    if not token:
        return None
    if token in SESSIONS:
        return SESSIONS[token]
    if "." not in token:
        return None
    try:
        b64, sig_b64 = token.split(".", 1)
        expected = hmac.new(SESSION_SECRET, b64.encode("ascii"), hashlib.sha256).digest()
        expected_b64 = base64.urlsafe_b64encode(expected).decode("ascii").rstrip("=")
        if not hmac.compare_digest(sig_b64, expected_b64):
            return None
        padded = b64 + "=" * (-len(b64) % 4)
        user = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if isinstance(user, dict) and user.get("role") in ("patient", "family", "doctor"):
            return user
    except Exception:
        return None
    return None


def ensure_db():
    global _DB_READY
    if _DB_READY and os.path.exists(DB_PATH):
        return
    with _DB_INIT_LOCK:
        if _DB_READY and os.path.exists(DB_PATH):
            return
        init_db()
        _DB_READY = True


def init_db():
    with DB_LOCK:
        conn = get_db()
        cur = conn.cursor()
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                name TEXT NOT NULL,
                role TEXT NOT NULL,
                initials TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS patients (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                initials TEXT NOT NULL,
                device_id TEXT NOT NULL,
                caregiver_id TEXT,
                doctor_id TEXT,
                last_seen TEXT,
                battery_pct INTEGER DEFAULT NULL,
                battery_updated TEXT DEFAULT NULL
            );
            CREATE TABLE IF NOT EXISTS events (
                id TEXT PRIMARY KEY,
                patient_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                date TEXT NOT NULL,
                time TEXT NOT NULL,
                freq REAL NOT NULL,
                duration INTEGER NOT NULL,
                intensity REAL,
                quality TEXT NOT NULL,
                battery_pct INTEGER DEFAULT NULL,
                ack INTEGER NOT NULL DEFAULT 0,
                is_simulated INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL,
                patient_id TEXT NOT NULL,
                title TEXT NOT NULL,
                body TEXT DEFAULT '',
                date TEXT NOT NULL,
                time TEXT NOT NULL,
                freq REAL NOT NULL,
                duration INTEGER NOT NULL,
                device_id TEXT NOT NULL,
                notif_type TEXT DEFAULT 'tremor_event',
                battery_pct INTEGER DEFAULT NULL,
                read INTEGER NOT NULL DEFAULT 0,
                acknowledged INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS doctor_notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                patient_id TEXT NOT NULL,
                author_name TEXT NOT NULL,
                text TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS consent_grants (
                patient_id TEXT NOT NULL,
                grantee_role TEXT NOT NULL,
                grantee_name TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY (patient_id, grantee_role)
            );
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL
            );
            """
        )

        # Migrate: add battery columns if they don't exist yet (safe on existing DBs)
        for col_sql in [
            "ALTER TABLE patients ADD COLUMN battery_pct INTEGER DEFAULT NULL",
            "ALTER TABLE patients ADD COLUMN battery_updated TEXT DEFAULT NULL",
            "ALTER TABLE events ADD COLUMN battery_pct INTEGER DEFAULT NULL",
            "ALTER TABLE notifications ADD COLUMN body TEXT DEFAULT ''",
            "ALTER TABLE notifications ADD COLUMN notif_type TEXT DEFAULT 'tremor_event'",
            "ALTER TABLE notifications ADD COLUMN battery_pct INTEGER DEFAULT NULL",
        ]:
            try:
                conn.execute(col_sql)
            except Exception:
                pass

        # Seed users if empty
        if cur.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            demo_pw = hash_pw("demo1234")
            cur.executemany(
                "INSERT INTO users (id, email, password_hash, name, role, initials) VALUES (?, ?, ?, ?, ?, ?)",
                [
                    ("USR_PATIENT_01", "patient@neuro-stabilizer.local", demo_pw, "Demo Patient 01", "patient", "DP"),
                    ("USR_FAMILY_01", "family@neuro-stabilizer.local", demo_pw, "Priya Shah", "family", "PS"),
                    ("USR_DOCTOR_01", "doctor@neuro-stabilizer.local", demo_pw, "Dr. A. Mehta", "doctor", "AM"),
                ],
            )
            cur.executemany(
                "INSERT INTO patients (id, name, initials, device_id, caregiver_id, doctor_id, last_seen, battery_pct, battery_updated) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    ("PATIENT_DEMO_001", "Demo Patient 01", "DP", "NS_DEVICE_001", "USR_FAMILY_01", "USR_DOCTOR_01", "2026-11-28T14:32:10Z", 73, "2026-11-28T14:32:10Z"),
                    ("PATIENT_DEMO_002", "Demo Patient 02", "AM", "NS_DEVICE_002", "USR_FAMILY_01", "USR_DOCTOR_01", "2026-11-28T11:08:00Z", 42, "2026-11-28T11:08:00Z"),
                    ("PATIENT_DEMO_003", "Demo Patient 03", "RK", "NS_DEVICE_003", "USR_FAMILY_01", "USR_DOCTOR_01", "2026-11-27T19:42:00Z", 18, "2026-11-27T19:42:00Z"),
                ],
            )

            seed_events = [
                ("EVT-0068", "PATIENT_DEMO_001", "NS_DEVICE_001", "possible_tremor", "2026-11-28", "14:32", 5.4, 18, 0.72, "Good",  73),
                ("EVT-0067", "PATIENT_DEMO_001", "NS_DEVICE_001", "possible_tremor", "2026-11-28", "11:14", 4.8, 12, 0.51, "Good",  78),
                ("EVT-0066", "PATIENT_DEMO_001", "NS_DEVICE_001", "possible_tremor", "2026-11-27", "20:46", 6.1, 24, 0.68, "Fair",  61),
                ("EVT-0065", "PATIENT_DEMO_001", "NS_DEVICE_001", "possible_tremor", "2026-11-27", "16:09", 5.2, 16, 0.44, "Good",  65),
                ("EVT-0064", "PATIENT_DEMO_001", "NS_DEVICE_001", "possible_tremor", "2026-11-26", "09:37", 4.6,  9, 0.38, "Good",  88),
                ("EVT-0063", "PATIENT_DEMO_001", "NS_DEVICE_001", "possible_tremor", "2026-11-25", "19:21", 6.4, 21, 0.77, "Fair",  54),
                ("EVT-0062", "PATIENT_DEMO_001", "NS_DEVICE_001", "possible_tremor", "2026-11-24", "13:05", 5.7, 14, 0.57, "Good",  92),
                ("EVT-0061", "PATIENT_DEMO_001", "NS_DEVICE_001", "possible_tremor", "2026-11-22", "08:56", 4.9, 11, 0.42, "Good",  47),
                ("EVT-0060", "PATIENT_DEMO_001", "NS_DEVICE_001", "possible_tremor", "2026-11-21", "17:45", 5.6, 19, 0.62, "Good",  31),
                ("EVT-0059", "PATIENT_DEMO_001", "NS_DEVICE_001", "possible_tremor", "2026-11-19", "10:18", 6.0, 15, 0.59, "Fair",  85),
                ("EVT-0058", "PATIENT_DEMO_001", "NS_DEVICE_001", "possible_tremor", "2026-11-16", "21:02", 5.1, 13, 0.48, "Good",  67),
                ("EVT-0057", "PATIENT_DEMO_001", "NS_DEVICE_001", "possible_tremor", "2026-11-13", "12:27", 4.7, 10, 0.35, "Good",  93),
                ("EVT-0056", "PATIENT_DEMO_001", "NS_DEVICE_001", "possible_tremor", "2026-11-10", "18:31", 6.3, 22, 0.73, "Fair",  22),
                ("EVT-0055", "PATIENT_DEMO_001", "NS_DEVICE_001", "possible_tremor", "2026-11-07", "07:54", 5.3, 17, 0.54, "Good",  58),
                ("EVT-0054", "PATIENT_DEMO_001", "NS_DEVICE_001", "possible_tremor", "2026-11-02", "15:16", 4.5,  8, 0.31, "Good",  76),
            ]
            for e in seed_events:
                cur.execute(
                    "INSERT INTO events (id, patient_id, device_id, event_type, date, time, freq, duration, intensity, quality, battery_pct, ack, is_simulated, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
                    (*e[:10], e[10], 1 if e[0] != "EVT-0068" else 0, f"{e[4]}T{e[5]}:00Z"),
                )
            for e in seed_events[:5]:
                cur.execute(
                    "INSERT INTO notifications (event_id, patient_id, title, body, date, time, freq, duration, device_id, notif_type, battery_pct, read, acknowledged, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (e[0], e[1], "Possible tremor event recorded",
                     f"Freq {e[6]:.1f} Hz · {e[7]}s · Battery {e[10]}%",
                     e[4], e[5], e[6], e[7], e[2], "tremor_event", e[10],
                     1 if e[0] != "EVT-0068" else 0, 1 if e[0] != "EVT-0068" else 0,
                     f"{e[4]}T{e[5]}:00Z"),
                )
            # Seed a low-battery notification for Patient 03
            cur.execute(
                "INSERT INTO notifications (event_id, patient_id, title, body, date, time, freq, duration, device_id, notif_type, battery_pct, read, acknowledged, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                ("EVT-BAT-003", "PATIENT_DEMO_003", "Low battery warning",
                 "Device NS_DEVICE_003 battery is at 18% — please charge the glove soon.",
                 "2026-11-27", "19:42", 0.0, 0, "NS_DEVICE_003", "battery_low", 18, 0, 0,
                 "2026-11-27T19:42:00Z"),
            )
            cur.execute(
                "INSERT INTO doctor_notes (patient_id, author_name, text, created_at) VALUES (?, ?, ?, ?)",
                ("PATIENT_DEMO_001", "Dr. A. Mehta",
                 "Reviewed 7-day synthetic event pattern and sensor quality indicators. Frequency clustered between 4.6 and 6.4 Hz. Scheduled follow-up discussion.",
                 "27 Nov 2026 · 16:20"),
            )
            cur.executemany(
                "INSERT INTO consent_grants (patient_id, grantee_role, grantee_name, enabled) VALUES (?, ?, ?, 1)",
                [
                    ("PATIENT_DEMO_001", "family", "Priya Shah"),
                    ("PATIENT_DEMO_001", "doctor", "Dr. A. Mehta"),
                ],
            )
            cur.executemany(
                "INSERT INTO audit_logs (ts, actor, action) VALUES (?, ?, ?)",
                [
                    ("28 Nov 2026 · 14:32", "System Ingestion (Seeded)", "Stored synthetic event EVT-0068 (5.4 Hz, 18s, batt 73%)"),
                    ("28 Nov 2026 · 11:18", "Priya Shah (Caregiver)", "Acknowledged notification for EVT-0067"),
                    ("27 Nov 2026 · 16:20", "Dr. A. Mehta (Doctor)", "Added clinician observation to PATIENT_DEMO_001"),
                    ("27 Nov 2026 · 19:42", "Device NS_DEVICE_003", "Low battery alert broadcast (18%)"),
                ],
            )
        conn.commit()
        conn.close()


def broadcast_sse(event_name: str, payload: dict):
    msg = f"event: {event_name}\ndata: {json.dumps(payload)}\n\n"
    with SSE_LOCK:
        dead = []
        for q in SSE_CLIENTS:
            try:
                q.put_nowait(msg)
            except Exception:
                dead.append(q)
        for q in dead:
            SSE_CLIENTS.remove(q)


def _maybe_broadcast_battery(device_id: str, battery_pct: int):
    """Broadcast battery SSE event if below threshold (debounced by 5% change)."""
    global _LAST_BATTERY
    last = _LAST_BATTERY.get(device_id)
    if last is not None and abs(last - battery_pct) < 5:
        return  # no significant change
    _LAST_BATTERY[device_id] = battery_pct
    if battery_pct <= BATTERY_CRITICAL_PCT:
        level = "critical"
        msg = f"Device {device_id} battery is critically low ({battery_pct}%) — charge the glove immediately."
    elif battery_pct <= BATTERY_LOW_PCT:
        level = "low"
        msg = f"Device {device_id} battery is low ({battery_pct}%) — please charge the glove soon."
    else:
        return  # no alert needed
    broadcast_sse("battery_alert", {
        "device_id": device_id,
        "battery_pct": battery_pct,
        "level": level,
        "message": msg,
    })


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, format, *args):
        pass

    def _send_json(self, code: int, data: dict, extra_headers=None):
        body = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 1_000_000:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def _get_session_user(self):
        cookie = self.headers.get("Cookie", "")
        token = None
        for part in cookie.split(";"):
            part = part.strip()
            if part.startswith("ns_session="):
                token = part.split("=", 1)[1]
                break
        if not token:
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                token = auth[7:].strip()
        return verify_session_token(token) if token else None

    def _session_cookie(self, token: str, clear: bool = False) -> str:
        proto = (self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
        sec = "; Secure" if (proto == "https" or IS_VERCEL) else ""
        if clear:
            return f"ns_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{sec}"
        return f"ns_session={token}; Path=/; HttpOnly; SameSite=Lax{sec}"

    def _parse_target(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        path = parsed.path
        if path == "/api/index.py" and "__ns_path" in qs:
            ns_path = qs["__ns_path"][0]
            if not ns_path.startswith("/"):
                ns_path = "/" + ns_path
            path = ns_path
        return path, qs

    def _public_origin(self):
        host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "").split(",")[0].strip()
        proto = (self.headers.get("X-Forwarded-Proto") or ("https" if IS_VERCEL else "http")).split(",")[0].strip()
        hostname = host.split(":")[0].lower()
        is_local = hostname in ("", "localhost", "127.0.0.1", "0.0.0.0") or hostname.startswith("192.168.") or hostname.startswith("10.")
        if host and not is_local:
            return f"{proto}://{host}/"
        return f"http://{get_lan_ip()}:{PORT}/"

    def _audit(self, actor: str, action: str):
        ts = datetime.now().strftime("%d %b %Y · %H:%M")
        with DB_LOCK:
            conn = get_db()
            conn.execute("INSERT INTO audit_logs (ts, actor, action) VALUES (?, ?, ?)", (ts, actor, action))
            conn.commit()
            conn.close()

    def do_GET(self):
        ensure_db()
        path, qs = self._parse_target()

        if path == "/api/health":
            self._send_json(200, {"status": "ok", "db": "sqlite", "serverless": IS_VERCEL, "sse_clients": len(SSE_CLIENTS)})
            return

        if path == "/api/network-info":
            lan_ip = get_lan_ip()
            public_url = self._public_origin()
            self._send_json(200, {
                "port": PORT,
                "lan_ip": lan_ip,
                "lan_url": f"http://{lan_ip}:{PORT}/",
                "localhost_url": f"http://localhost:{PORT}/",
                "public_url": public_url,
                "serverless": IS_VERCEL,
            })
            return

        if path == "/api/qr.svg":
            target_url = (qs.get("url", [""])[0] or self._public_origin()).strip()
            svg = qr_gen.qr_svg(target_url).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml; charset=utf-8")
            self.send_header("Content-Length", str(len(svg)))
            self.send_header("Cache-Control", "no-store")
            if qs.get("download", ["0"])[0] == "1":
                self.send_header("Content-Disposition", 'attachment; filename="neuro-stabilizer-qr.svg"')
            self.end_headers()
            self.wfile.write(svg)
            return

        if path == "/api/qr.png":
            target_url = (qs.get("url", [""])[0] or self._public_origin()).strip()
            card = qs.get("card", ["1"])[0] == "1"
            png = qr_gen.qr_png_bytes(target_url, card=card, subtitle=target_url)
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(png)))
            self.send_header("Cache-Control", "no-store")
            if qs.get("download", ["0"])[0] == "1":
                self.send_header("Content-Disposition", 'attachment; filename="neuro-stabilizer-qr.png"')
            self.end_headers()
            self.wfile.write(png)
            return

        if path == "/api/stream":
            user = self._get_session_user()
            if not user:
                self._send_json(401, {"error": "Authentication required"})
                return
            if IS_VERCEL:
                body = b'retry: 15000\nevent: connected\ndata: {"ok":true,"serverless":true}\n\n'
                self.close_connection = True
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            q = queue.Queue()
            with SSE_LOCK:
                SSE_CLIENTS.append(q)
            try:
                self.wfile.write(b'event: connected\ndata: {"ok":true}\n\n')
                self.wfile.flush()
                while True:
                    try:
                        msg = q.get(timeout=15)
                        self.wfile.write(msg.encode("utf-8"))
                        self.wfile.flush()
                    except queue.Empty:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
            except Exception:
                pass
            finally:
                with SSE_LOCK:
                    if q in SSE_CLIENTS:
                        SSE_CLIENTS.remove(q)
            return

        if path == "/api/bootstrap":
            user = self._get_session_user()
            if not user:
                self._send_json(401, {"error": "Authentication required"})
                return
            with DB_LOCK:
                conn = get_db()
                patients = [dict(r) for r in conn.execute("SELECT * FROM patients ORDER BY id").fetchall()]
                if user["role"] != "doctor":
                    patients = [p for p in patients if p["id"] == "PATIENT_DEMO_001"]
                events = [dict(r) for r in conn.execute(
                    "SELECT * FROM events WHERE patient_id='PATIENT_DEMO_001' ORDER BY date DESC, time DESC"
                ).fetchall()]
                notifications = [dict(r) for r in conn.execute(
                    "SELECT * FROM notifications WHERE patient_id='PATIENT_DEMO_001' ORDER BY id DESC"
                ).fetchall()]
                notes = [dict(r) for r in conn.execute(
                    "SELECT * FROM doctor_notes WHERE patient_id='PATIENT_DEMO_001' ORDER BY id DESC"
                ).fetchall()] if user["role"] in ("doctor", "patient") else []
                consents = [dict(r) for r in conn.execute(
                    "SELECT * FROM consent_grants WHERE patient_id='PATIENT_DEMO_001'"
                ).fetchall()]
                audit_logs = [dict(r) for r in conn.execute(
                    "SELECT * FROM audit_logs ORDER BY id DESC LIMIT 20"
                ).fetchall()]
                # Device battery snapshot
                device_status = {row["device_id"]: {
                    "battery_pct": row["battery_pct"],
                    "battery_updated": row["battery_updated"],
                    "last_seen": row["last_seen"],
                } for row in conn.execute("SELECT device_id, battery_pct, battery_updated, last_seen FROM patients").fetchall()}
                conn.close()
            self._send_json(200, {
                "user": user,
                "patients": patients,
                "events": events,
                "notifications": notifications,
                "notes": notes,
                "consents": consents,
                "audit_logs": audit_logs,
                "device_status": device_status,
                "serverless": IS_VERCEL,
            })
            return

        # Serve static files
        rel = "index.html" if path in ("/", "/admin", "/signin", "/register", "/qr") else path.lstrip("/")
        full = os.path.normpath(os.path.join(BASE_DIR, rel))
        if not full.startswith(BASE_DIR) or not os.path.isfile(full):
            self.send_error(404, "Not found")
            return
        ctype, _ = mimetypes.guess_type(full)
        with open(full, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        ensure_db()
        path, _ = self._parse_target()

        if path == "/api/admin/unlock":
            body = self._read_json()
            passcode = (body.get("passcode") or "").strip()
            if passcode != ADMIN_PASSCODE:
                self._audit("Anonymous", "Failed /admin passcode attempt")
                self._send_json(403, {"error": "Invalid admin passcode"})
                return
            self._audit("Admin", "Unlocked /admin control panel")
            self._send_json(200, {
                "unlocked": True,
                "device_key": DEVICE_API_KEY,
                "accounts": [
                    {"role": "patient", "label": "Patient Account", "email": "patient@neuro-stabilizer.local", "password": "demo1234"},
                    {"role": "family",  "label": "Family / Caregiver", "email": "family@neuro-stabilizer.local",  "password": "demo1234"},
                    {"role": "doctor",  "label": "Registered Doctor",  "email": "doctor@neuro-stabilizer.local",  "password": "demo1234"},
                ],
            })
            return

        if path == "/api/auth/register":
            body = self._read_json()
            name    = (body.get("name") or "").strip()
            email   = (body.get("email") or "").strip().lower()
            password = body.get("password") or ""
            role    = (body.get("role") or "").strip().lower()

            # Validation
            if not name or not email or not password or role not in ("patient", "family", "doctor"):
                self._send_json(400, {"error": "Name, email, password, and a valid role are required."})
                return
            if len(password) < 6:
                self._send_json(400, {"error": "Password must be at least 6 characters."})
                return
            if not re.match(r"[^@]+@[^@]+\.[^@]+", email):
                self._send_json(400, {"error": "Please enter a valid email address."})
                return

            initials = make_initials(name)
            user_id  = "USR_" + secrets.token_hex(6).upper()
            pw_hash  = hash_pw(password)

            with DB_LOCK:
                conn = get_db()
                existing = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
                if existing:
                    conn.close()
                    self._send_json(409, {"error": "An account with this email already exists."})
                    return
                conn.execute(
                    "INSERT INTO users (id, email, password_hash, name, role, initials) VALUES (?, ?, ?, ?, ?, ?)",
                    (user_id, email, pw_hash, name, role, initials),
                )
                conn.commit()
                conn.close()

            # Auto-login after registration
            user  = {"id": user_id, "email": email, "name": name, "role": role, "initials": initials}
            token = sign_session_token(user)
            SESSIONS[token] = user
            self._audit(f"{name} ({role})", "Registered new account and signed in")
            self._send_json(201, {"user": user, "token": token}, extra_headers={
                "Set-Cookie": self._session_cookie(token)
            })
            return

        if path == "/api/auth/login":
            body = self._read_json()
            email    = (body.get("email") or "").strip().lower()
            password = body.get("password") or ""
            with DB_LOCK:
                conn = get_db()
                row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
                conn.close()
            if not row or row["password_hash"] != hash_pw(password):
                self._send_json(401, {"error": "Invalid email or password"})
                return
            user  = {"id": row["id"], "email": row["email"], "name": row["name"], "role": row["role"], "initials": row["initials"]}
            token = sign_session_token(user)
            SESSIONS[token] = user
            self._audit(f"{user['name']} ({user['role']})", "Signed in to platform")
            self._send_json(200, {"user": user, "token": token}, extra_headers={
                "Set-Cookie": self._session_cookie(token)
            })
            return

        if path == "/api/auth/logout":
            cookie = self.headers.get("Cookie", "")
            for part in cookie.split(";"):
                part = part.strip()
                if part.startswith("ns_session="):
                    SESSIONS.pop(part.split("=", 1)[1], None)
            self._send_json(200, {"ok": True}, extra_headers={"Set-Cookie": self._session_cookie("", clear=True)})
            return

        if path == "/api/device-events":
            dev_key = self.headers.get("X-Device-Key", "")
            user = self._get_session_user()
            if dev_key != DEVICE_API_KEY and not user:
                self._send_json(401, {"error": "Unauthorized device or session"})
                return
            body = self._read_json()
            try:
                freq      = float(body.get("frequency_hz", 5.4))
                duration  = int(body.get("duration_seconds", 16))
                intensity = body.get("intensity_estimate")
                intensity = float(intensity) if intensity is not None else None
                quality   = str(body.get("sensor_quality", "Good")).capitalize()
                device_id = str(body.get("device_id", "NS_DEVICE_001"))
                is_sim    = 1 if body.get("is_simulated", True) else 0
                battery_pct = body.get("battery_pct")
                battery_pct = int(battery_pct) if battery_pct is not None else None
                # clamp
                if battery_pct is not None:
                    battery_pct = max(0, min(100, battery_pct))
            except (TypeError, ValueError):
                self._send_json(400, {"error": "Invalid numeric event payload"})
                return

            now      = datetime.now()
            date_str = body.get("date") or "2026-11-28"
            time_str = body.get("time") or now.strftime("%H:%M")

            with DB_LOCK:
                conn = get_db()
                cnt    = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                evt_id = f"EVT-{68 + cnt + 1:04d}"
                created_at = datetime.now(timezone.utc).isoformat()
                conn.execute(
                    "INSERT INTO events (id, patient_id, device_id, event_type, date, time, freq, duration, intensity, quality, battery_pct, ack, is_simulated, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
                    (evt_id, "PATIENT_DEMO_001", device_id, "possible_tremor",
                     date_str, time_str, freq, duration, intensity, quality, battery_pct, is_sim, created_at),
                )
                conn.execute(
                    "INSERT INTO notifications (event_id, patient_id, title, body, date, time, freq, duration, device_id, notif_type, battery_pct, read, acknowledged, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?)",
                    (evt_id, "PATIENT_DEMO_001", "Possible tremor event recorded",
                     f"Freq {freq:.1f} Hz · {duration}s" + (f" · Battery {battery_pct}%" if battery_pct is not None else ""),
                     date_str, time_str, freq, duration, device_id, "tremor_event", battery_pct, created_at),
                )
                # Update device last_seen and battery
                if battery_pct is not None:
                    conn.execute(
                        "UPDATE patients SET last_seen = ?, battery_pct = ?, battery_updated = ? WHERE device_id = ?",
                        (created_at, battery_pct, created_at, device_id),
                    )
                else:
                    conn.execute("UPDATE patients SET last_seen = ? WHERE device_id = ?", (created_at, device_id))
                conn.commit()
                conn.close()

            actor = "ESP32 Ingestion" if dev_key == DEVICE_API_KEY else f"Simulator ({user['name']})"
            batt_note = f", batt {battery_pct}%" if battery_pct is not None else ""
            self._audit(actor, f"Recorded event {evt_id} ({freq:.1f} Hz, {duration}s{batt_note})")

            evt_obj = {
                "id": evt_id, "patient_id": "PATIENT_DEMO_001", "device_id": device_id,
                "date": date_str, "time": time_str, "freq": freq, "duration": duration,
                "intensity": intensity, "quality": quality, "battery_pct": battery_pct,
                "ack": 0, "is_simulated": is_sim,
            }
            broadcast_sse("new_event", evt_obj)

            # Possibly broadcast battery alert
            if battery_pct is not None:
                _maybe_broadcast_battery(device_id, battery_pct)

            self._send_json(201, {"event": evt_obj})
            return

        user = self._get_session_user()
        if not user:
            self._send_json(401, {"error": "Authentication required"})
            return

        if path.startswith("/api/events/") and path.endswith("/acknowledge"):
            evt_id = path.split("/")[3]
            with DB_LOCK:
                conn = get_db()
                conn.execute("UPDATE events SET ack = 1 WHERE id = ?", (evt_id,))
                conn.execute("UPDATE notifications SET read = 1, acknowledged = 1 WHERE event_id = ?", (evt_id,))
                conn.commit()
                conn.close()
            self._audit(f"{user['name']} ({user['role']})", f"Acknowledged event {evt_id}")
            broadcast_sse("ack_event", {"event_id": evt_id})
            self._send_json(200, {"ok": True})
            return

        if path == "/api/notifications/read-all":
            with DB_LOCK:
                conn = get_db()
                conn.execute("UPDATE notifications SET read = 1")
                conn.commit()
                conn.close()
            self._send_json(200, {"ok": True})
            return

        if path == "/api/notes":
            if user["role"] != "doctor":
                self._send_json(403, {"error": "Only registered doctors can add clinical notes"})
                return
            body = self._read_json()
            text = (body.get("text") or "").strip()
            if not text:
                self._send_json(400, {"error": "Note text is required"})
                return
            when = datetime.now().strftime("%d %b %Y · %H:%M")
            with DB_LOCK:
                conn = get_db()
                conn.execute(
                    "INSERT INTO doctor_notes (patient_id, author_name, text, created_at) VALUES (?, ?, ?, ?)",
                    ("PATIENT_DEMO_001", user["name"], text, when),
                )
                conn.commit()
                conn.close()
            self._audit(f"{user['name']} (doctor)", "Added clinical observation note")
            self._send_json(201, {"ok": True})
            return

        if path == "/api/privacy/consent":
            body = self._read_json()
            grantee_role = body.get("grantee_role")
            enabled = 1 if body.get("enabled") else 0
            with DB_LOCK:
                conn = get_db()
                conn.execute(
                    "UPDATE consent_grants SET enabled = ? WHERE patient_id = 'PATIENT_DEMO_001' AND grantee_role = ?",
                    (enabled, grantee_role),
                )
                conn.commit()
                conn.close()
            self._audit(f"{user['name']} ({user['role']})", f"Updated {grantee_role} consent to {'enabled' if enabled else 'revoked'}")
            self._send_json(200, {"ok": True})
            return

        self._send_json(404, {"error": "Unknown API route"})


class ReuseThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True


def generate_static_qr():
    lan_ip = get_lan_ip()
    url = f"http://{lan_ip}:{PORT}/"
    try:
        with open(os.path.join(BASE_DIR, "neuro-stabilizer-qr.png"), "wb") as f:
            f.write(qr_gen.qr_png_bytes(url, card=True, subtitle=url))
        with open(os.path.join(BASE_DIR, "neuro-stabilizer-qr.svg"), "w", encoding="utf-8") as f:
            f.write(qr_gen.qr_svg(url))
    except Exception:
        pass


if __name__ == "__main__":
    _ensure_stdio()
    init_db()
    generate_static_qr()
    try:
        server = ReuseThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    except OSError as exc:
        print(f"Port {PORT} unavailable ({exc}); server may already be running.")
        sys.exit(0)
    print(f"Neuro-Stabilizer server running on http://localhost:{PORT} (LAN: http://{get_lan_ip()}:{PORT})")
    server.serve_forever()
