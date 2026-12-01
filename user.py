# NORD SMS - User Panel + per-user API gateway (Render service #1)
# Env: SESSION_SECRET, FIREBASE_DB_URL, FIREBASE_SECRET, FIREBASE_PATH, MASTER_API_BASE_URL,
#      MASTER_API_KEY, PUBLIC_BASE_URL, COOKIE_SECURE (set 0 only for local http testing)
# Run with ONE gunicorn worker (threads are fine): gunicorn User:app --workers 1 --threads 8
import os, re, json, time, secrets, hashlib, threading, html, csv, io
from collections import Counter, defaultdict, deque
from functools import wraps
from datetime import datetime, timezone, timedelta
import requests
from flask import Flask, request, redirect, session, jsonify, Response, g
from werkzeug.security import check_password_hash
from google.oauth2 import service_account
from google.auth.transport.requests import Request as GReq

app = Flask(__name__)
app.secret_key = os.getenv("SESSION_SECRET", "")
if not app.secret_key:
    raise RuntimeError("Set SESSION_SECRET.")
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "1") != "0",
                  PERMANENT_SESSION_LIFETIME=timedelta(days=14))
PORT = int(os.getenv("PORT", "10000"))
DB_URL = os.getenv("FIREBASE_DB_URL", "").rstrip("/")
DB_SECRET = os.getenv("FIREBASE_SECRET", "")
DB_PATH = os.getenv("FIREBASE_PATH", "nordsms").strip("/")
MASTER_URL = os.getenv("MASTER_API_BASE_URL", "").rstrip("/")
MASTER_KEY = os.getenv("MASTER_API_KEY", "")
PUBLIC = os.getenv("PUBLIC_BASE_URL", "").rstrip("/")

DEFAULTS = dict(
    site_name="NORD SMS", badge_text="NORD", tagline="Premium SMS access", logo="", accent="#ef4444",
    ok_color="#16a34a", theme="light", welcome_title="Welcome Back", welcome_sub="Sign in to manage your account",
    announce_title="Welcome to NORD SMS!", announce_text="Fast number delivery, smooth performance and reliable payments.",
    telegram="", bdt_rate="100", otp_rate="0.02", timeout_min="10", tz="6", access_mode="coming_soon",
    access_msg="Contact your admin for group access and active ranges.", maintenance="0",
    maint_msg="We are updating the system. Please check back soon.", dev_title="Are you a developer?",
    dev_text="Use the personal API to get numbers and read OTPs from your own app.",
    forgot_msg="Contact the administrator to reset your password.", passkey_msg="Passkey sign-in is not available yet.",
    hidden="", api_limit="60", wd_step="0.5", api_default="0")
DEFAULT_GW = {"usdt_sol": {"name": "USDT SOL Network", "desc": "USDT on Solana - fast settlement, low network fees.",
                           "min": 0.5, "max": 500, "enabled": 1,
                           "fields": [{"key": "name", "label": "Your Name", "req": 1, "type": "text"},
                                      {"key": "address", "label": "SOL Address", "req": 1, "type": "text"},
                                      {"key": "ban", "label": "Are you sure you are not a resident of a crypto-banned country?", "req": 1, "type": "text"}]}}
CC = {"1": "US/Canada", "7": "Russia", "20": "Egypt", "27": "South Africa", "30": "Greece", "31": "Netherlands", "32": "Belgium",
      "33": "France", "34": "Spain", "36": "Hungary", "39": "Italy", "40": "Romania", "41": "Switzerland", "43": "Austria",
      "44": "United Kingdom", "45": "Denmark", "46": "Sweden", "47": "Norway", "48": "Poland", "49": "Germany", "51": "Peru",
      "52": "Mexico", "53": "Cuba", "54": "Argentina", "55": "Brazil", "56": "Chile", "57": "Colombia", "58": "Venezuela",
      "60": "Malaysia", "61": "Australia", "62": "Indonesia", "63": "Philippines", "64": "New Zealand", "65": "Singapore",
      "66": "Thailand", "76": "Kazakhstan", "77": "Kazakhstan", "81": "Japan", "82": "South Korea", "84": "Vietnam", "86": "China",
      "90": "Turkey", "91": "India", "92": "Pakistan", "93": "Afghanistan", "94": "Sri Lanka", "95": "Myanmar", "98": "Iran",
      "212": "Morocco", "213": "Algeria", "216": "Tunisia", "218": "Libya", "220": "Gambia", "221": "Senegal", "223": "Mali",
      "224": "Guinea", "225": "Ivory Coast", "226": "Burkina Faso", "227": "Niger", "228": "Togo", "229": "Benin", "233": "Ghana",
      "234": "Nigeria", "237": "Cameroon", "243": "DR Congo", "251": "Ethiopia", "254": "Kenya", "255": "Tanzania", "256": "Uganda",
      "261": "Madagascar", "351": "Portugal", "353": "Ireland", "358": "Finland", "380": "Ukraine", "420": "Czechia",
      "855": "Cambodia", "880": "Bangladesh", "960": "Maldives", "962": "Jordan", "963": "Syria", "964": "Iraq", "966": "Saudi Arabia",
      "971": "UAE", "972": "Israel", "977": "Nepal", "992": "Tajikistan", "994": "Azerbaijan", "995": "Georgia", "996": "Kyrgyzstan",
      "998": "Uzbekistan"}


# ---------------------------------------------------------------- database
_tok = {"v": None, "exp": 0}
_tl = threading.Lock()


def token():
    with _tl:
        if _tok["v"] and time.time() < _tok["exp"] - 120:
            return _tok["v"]
        if not DB_SECRET:
            raise RuntimeError("FIREBASE_SECRET is missing.")
        sc = ["https://www.googleapis.com/auth/firebase.database", "https://www.googleapis.com/auth/userinfo.email"]
        if DB_SECRET.lstrip().startswith("{"):
            info = json.loads(DB_SECRET)
            if info.get("private_key"):
                info["private_key"] = info["private_key"].replace("\\n", "\n")
            c = service_account.Credentials.from_service_account_info(info, scopes=sc)
        else:
            c = service_account.Credentials.from_service_account_file(DB_SECRET, scopes=sc)
        c.refresh(GReq())
        _tok["v"] = c.token
        _tok["exp"] = c.expiry.replace(tzinfo=timezone.utc).timestamp() if c.expiry else time.time() + 3000
        return _tok["v"]


def _url(path):
    if not DB_URL:
        raise RuntimeError("FIREBASE_DB_URL is missing.")
    return DB_URL + "/" + "/".join(x for x in (DB_PATH, path.strip("/")) if x) + ".json"


def db(path="", method="GET", value=None, params=None):
    q = {"access_token": token()}
    q.update(params or {})
    try:
        r = requests.request(method, _url(path), params=q, json=value, timeout=25)
        if not r.ok:
            app.logger.error("Firebase %s %s -> %s %s", method, path, r.status_code, r.text[:300])
        r.raise_for_status()
        return r.json() if r.content else None
    except requests.RequestException as ex:
        raise RuntimeError("Database request failed (%s)" % type(ex).__name__) from ex


def get(path, default=None, params=None):
    v = db(path, "GET", None, params)
    return default if v is None else v


def put(path, v): return db(path, "PUT", v)
def patch(path, v): return db(path, "PATCH", v)


def incr(path, delta, floor=None):
    """Atomic numeric add using Firebase ETag. Returns the new value, or None if it would go below floor."""
    for _ in range(6):
        r = requests.get(_url(path), params={"access_token": token()}, headers={"X-Firebase-ETag": "true"}, timeout=25)
        r.raise_for_status()
        try:
            cur = float(r.json() or 0)
        except (TypeError, ValueError):
            cur = 0.0
        new = round(cur + delta, 6)
        if floor is not None and new < floor:
            return None
        w = requests.put(_url(path), params={"access_token": token()}, json=new, headers={"if-match": r.headers.get("ETag", "")}, timeout=25)
        if w.status_code == 412:
            continue
        w.raise_for_status()
        return new
    raise RuntimeError("Database is busy, try again.")


# ---------------------------------------------------------------- helpers
def e(x): return html.escape("" if x is None else str(x), quote=True)
def safe(s): return re.sub(r"[.$#\[\]/]", "_", str(s))
def sha(s): return hashlib.sha256(s.encode()).hexdigest()
def jd(x): return json.dumps(x).replace("</", "<\\/")
def flag(v): return str(v).lower() in ("1", "true", "on", "yes")
def digits(x): return re.sub(r"\D", "", str(x or ""))
def ip(): return (request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or request.remote_addr or "?")


def csrf():
    if not session.get("_c"):
        session["_c"] = secrets.token_urlsafe(24)
    return session["_c"]


_sc = {"t": 0, "v": {}}


def S():
    if time.time() - _sc["t"] > 20:
        try:
            _sc["v"] = get("settings/site", {}) or {}
        except Exception:
            app.logger.exception("settings read failed")
        _sc["t"] = time.time()
    d = dict(DEFAULTS)
    d.update({k: v for k, v in _sc["v"].items() if v is not None})
    return d


def num(k, d=0.0):
    try:
        return float(S().get(k, d))
    except (TypeError, ValueError):
        return d


def hexc(v, d):
    return v if re.fullmatch(r"#[0-9a-fA-F]{6}", str(v or "")) else d


def on_color(hx):
    r, g_, b = [int(hx[i:i + 2], 16) for i in (1, 3, 5)]
    return "#1b2230" if 0.299 * r + 0.587 * g_ + 0.114 * b > 160 else "#ffffff"


def money(x):
    try:
        x = float(x)
    except (TypeError, ValueError):
        x = 0.0
    return "$%.2f" % x if x == 0 or abs(x) >= 0.01 else "$%.4f" % x


def now_local(): return datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(hours=num("tz", 6))
def dstr(off=0): return (now_local() - timedelta(days=off)).strftime("%Y-%m-%d")
def day_of(ts): return (datetime.fromtimestamp(ts, timezone.utc).replace(tzinfo=None) + timedelta(hours=num("tz", 6))).strftime("%Y-%m-%d")


def tsec(t):
    try:
        t = float(t)
    except (TypeError, ValueError):
        return 0
    return t / 1000 if t > 1e11 else t


def ago(ts):
    d = max(0, int(time.time() - ts))
    for n, u in ((86400, "day"), (3600, "hour"), (60, "min")):
        if d >= n:
            v = d // n
            return "%d %s%s ago" % (v, u, "" if v == 1 or u == "min" else "s")
    return "just now"


def country(rng):
    d = digits(rng)
    for n in (4, 3, 2, 1):
        if d[:n] in CC:
            return CC[d[:n]]
    return "Unknown"


def maskn(s): return re.sub(r"\+?\d{7,}", "[hidden]", str(s or ""))


_fail = {}


def locked(k):
    t = _fail.get(k)
    if t and time.time() - t[1] > 600:
        _fail.pop(k, None)
        return False
    return bool(t and t[0] >= 5)


def bad(k):
    c = _fail.get(k, (0, 0))
    _fail[k] = (c[0] + 1, time.time())


@app.after_request
def hdr(r):
    r.headers.update({"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin"})
    return r


@app.before_request
def _csrf_check():
    if request.method == "POST" and not request.path.startswith("/api/"):
        x = request.headers.get("X-CSRF") or request.form.get("_csrf", "")
        if not x or not secrets.compare_digest(x, session.get("_c", "")):
            return ("Session expired. Reload the page and try again.", 400)


# ---------------------------------------------------------------- provider (master API)
_uc = {}


def upstream(method, path, payload=None, ttl=0):
    if path not in ("liveaccess", "console", "success-otp", "getnum"):
        return {"meta": {"code": 404, "status": "not_found"}, "message": "Endpoint not available"}, 404
    if not MASTER_URL or not MASTER_KEY:
        return {"meta": {"code": 503, "status": "unavailable"}, "message": "Provider is not configured"}, 503
    c = _uc.get(path)
    if method == "GET" and ttl and c and time.time() - c[0] < ttl:
        return c[1], c[2]
    try:
        r = requests.request(method, "%s/%s" % (MASTER_URL, path), headers={"mauthapi": MASTER_KEY}, json=payload, timeout=25)
        try:
            d = r.json()
        except ValueError:
            d = {"message": r.text[:300]}
        if method == "GET" and ttl and r.status_code == 200:
            _uc[path] = (time.time(), d, 200)
        return d, r.status_code
    except requests.RequestException as ex:
        return {"meta": {"code": 502, "status": "error"}, "message": type(ex).__name__}, 502


def _data(d, key):
    if isinstance(d, dict) and isinstance(d.get("data"), dict):
        v = d["data"].get(key)
        return v if isinstance(v, list) else []
    return []


def svc(): return [s for s in _data(upstream("GET", "liveaccess", ttl=60)[0], "services") if isinstance(s, dict)]
def hits(): return [h for h in _data(upstream("GET", "console", ttl=5)[0], "hits") if isinstance(h, dict)]


def otps():
    d, st = upstream("GET", "success-otp", ttl=5)
    return [o for o in _data(d, "otps") if isinstance(o, dict)] if st == 200 else None


def all_ranges():
    return [(str(s.get("sid", "")), str(r)) for s in svc() for r in (s.get("ranges") or [])]


# ---------------------------------------------------------------- numbers, stats, earnings
_sync = threading.Lock()


def find_code(msg):
    m = re.search(r"\b\d{3}[- ]?\d{3}\b|\b\d{4,8}\b", msg or "")
    return m.group(0) if m else (msg or "")[:24]


def guess(msg, sids):
    m, best = (msg or "").lower(), ""
    for s in sids:
        if len(str(s)) >= 3 and str(s).lower() in m and len(str(s)) > len(best):
            best = str(s)
    return best or "Other"


def record_number(uid, data):
    d = (data or {}).get("data") if isinstance(data, dict) else None
    if not (isinstance(data, dict) and (data.get("meta") or {}).get("code") == 200 and isinstance(d, dict)):
        return None
    now = int(time.time())
    rec = {"number": digits(d.get("no_plus_number") or d.get("full_number")), "national": str(d.get("national_number", "")),
           "full": str(d.get("full_number", "")), "country": d.get("country") or country(d.get("no_plus_number")),
           "operator": d.get("operator") or "", "status": "pending", "otp": "", "created_at": now}
    put("numbers/%s/%d_%s" % (uid, now * 1000, secrets.token_hex(3)), rec)
    incr("stats/%s/%s/alloc" % (uid, day_of(now)), 1)
    return rec


def sync_numbers(uid):
    nums = get("numbers/" + uid, {}, {"orderBy": '"$key"', "limitToLast": 200}) or {}
    pend = {k: v for k, v in nums.items() if isinstance(v, dict) and v.get("status") == "pending"}
    if not pend:
        return nums
    lst = otps()
    if lst is None:
        return nums
    ot = {}
    for o in lst:
        k = digits(o.get("number"))
        if k and tsec(o.get("time")) >= tsec(ot.get(k, {}).get("time")):
            ot[k] = o
    now, tmo, sids = int(time.time()), num("timeout_min", 10) * 60, [x.get("sid", "") for x in svc()]
    with _sync:
        for k, n in pend.items():
            if get("numbers/%s/%s/status" % (uid, k)) != "pending":
                continue
            created = int(n.get("created_at", now))
            day, o = day_of(created), ot.get(digits(n.get("number")))
            if o and tsec(o.get("time")) >= created - 30:
                amt, msg = round(num("otp_rate", 0.02), 6), str(o.get("message", ""))
                upd = {"status": "success", "otp": find_code(msg), "service": guess(msg, sids), "amount": amt, "done_at": now}
                patch("numbers/%s/%s" % (uid, k), upd)
                n.update(upd)
                incr("users/%s/balance" % uid, amt)
                incr("users/%s/lifetime_earning" % uid, amt)
                incr("stats/%s/%s/success" % (uid, day), 1)
                incr("stats/%s/%s/amount" % (uid, day), amt)
            elif now - created > tmo:
                patch("numbers/%s/%s" % (uid, k), {"status": "failed", "done_at": now})
                n["status"] = "failed"
                incr("stats/%s/%s/failed" % (uid, day), 1)
    return nums


def gateways():
    return get("gateways", {}) or DEFAULT_GW


# ---------------------------------------------------------------- auth
def user():
    if not hasattr(g, "u"):
        uid = session.get("uid")
        g.u = get("users/" + uid) if uid else None
    return g.u


def hid(s): return {x.strip() for x in str(s.get("hidden", "")).split(",") if x.strip()}


def auth(key=None, js=False):
    def deco(fn):
        @wraps(fn)
        def inner(*a, **kw):
            u = user()
            if not isinstance(u, dict) or u.get("status", "active") != "active":
                session.clear()
                return (jsonify(error="Signed out"), 401) if js else redirect("/login")
            s = S()
            if flag(s["maintenance"]):
                return (jsonify(error=s["maint_msg"]), 503) if js else notice("Maintenance", s["maint_msg"])
            if key and key in hid(s):
                return (jsonify(error="Disabled"), 404) if js else notice("Not available", "This page is turned off by the administrator.")
            return fn(*a, **kw)
        return inner
    return deco


def api_user():
    k = (request.headers.get("mauthapi") or request.headers.get("Authorization", "").removeprefix("Bearer ")).strip()
    if not k:
        return None
    uid = get("api_keys/" + sha(k))
    u = get("users/" + uid) if isinstance(uid, str) else None
    if not isinstance(u, dict) or u.get("status", "active") != "active":
        return None
    return (uid, u) if api_on(u) else None


def api_on(u):
    """True when the admin has unlocked API access for this user."""
    en = u.get("api_enabled")
    if en is None:
        en = bool(u.get("api_key_hash")) and not u.get("api_key_locked", False)
    return flag(en)


_rl = defaultdict(deque)


def rate_ok(uid):
    q, now, lim = _rl[uid], time.time(), int(num("api_limit", 60))
    while q and now - q[0] > 60:
        q.popleft()
    if len(q) >= lim:
        return False
    q.append(now)
    return True


# ---------------------------------------------------------------- UI
ICONS = {
    "grid": '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
    "hash": '<path d="M4 9h16M4 15h16M10 3 8 21M16 3l-2 18"/>', "terminal": '<path d="m4 17 6-6-6-6M12 19h8"/>',
    "chart": '<path d="M3 3v18h18"/><path d="m7 15 4-4 3 3 5-6"/>',
    "stack": '<rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/>',
    "search": '<circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/>',
    "globe": '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
    "user": '<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>',
    "card": '<rect x="2" y="5" width="20" height="14" rx="2"/><path d="M2 10h20"/>',
    "out": '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>',
    "cog": '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2"/>',
    "code": '<path d="m16 18 6-6-6-6M8 6l-6 6 6 6"/>', "menu": '<path d="M3 6h18M3 12h18M3 18h18"/>',
    "key": '<circle cx="8" cy="15" r="4"/><path d="m11 12 9-9M16 7l3 3"/>'}


def ic(n, s=18):
    return '<svg class="ic" width="%d" height="%d" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">%s</svg>' % (s, s, ICONS[n])


CSS = """
*{box-sizing:border-box}html{font-size:14px}
:root{--bg:#f4f5f8;--card:#fff;--tx:#1b2230;--mut:#8591a3;--bd:#e7ebf1;--soft:#f6f7fa;--bad:#dc2626;--pad:18px;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
[data-theme=dark]{--bg:#0f1218;--card:#171b23;--tx:#e8ecf3;--mut:#8b97a8;--bd:#262c38;--soft:#1d222b}
[data-density=compact]{--pad:11px}
body{margin:0;background:var(--bg);color:var(--tx);font-family:"Plus Jakarta Sans",system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif;line-height:1.45}
a{color:inherit}h1{font-size:23px;margin:0 0 4px;letter-spacing:-.3px}h2{font-size:15px;margin:0 0 12px}.mut{color:var(--mut)}.tiny{font-size:11px;color:var(--mut)}.mono{font-family:var(--mono)}.ac{color:var(--ac)}
.ic{flex:none}.side{position:fixed;inset:0 auto 0 0;width:236px;background:var(--card);border-right:1px solid var(--bd);padding:16px 12px;overflow:auto;z-index:30;display:flex;flex-direction:column;transition:width .2s}
.brand{display:flex;align-items:center;gap:10px;font-weight:800;font-size:18px;text-decoration:none;padding:4px 6px 14px}
.mark{display:inline-flex;align-items:center;justify-content:center;border-radius:10px;background:var(--ac);color:var(--on);font-weight:800}
.nav{display:flex;align-items:center;gap:12px;padding:10px 12px;border-radius:12px;color:var(--mut);text-decoration:none;font-weight:600;margin:2px 0;border:0;background:none;width:100%;font:inherit;font-weight:600;cursor:pointer;text-align:left}
.nav:hover{background:var(--soft);color:var(--tx)}.nav.on{background:var(--ac);color:var(--on)}.grp{font-size:12px;color:var(--mut);font-weight:700;margin:16px 12px 6px}
.devc{margin-top:auto;display:block;text-decoration:none;border:1px solid var(--bd);border-radius:16px;padding:14px;background:linear-gradient(135deg,color-mix(in srgb,var(--ac) 16%,var(--card)),var(--card))}
.devc b{display:block;margin:6px 0 4px}.devc span.tg{font-size:11px;font-weight:700;color:var(--ac)}
.main{margin-left:236px;padding:16px 24px 48px;max-width:1500px;transition:margin .2s}.sbc .side{width:68px}.sbc .main{margin-left:68px}.sbc .lbl,.sbc .devc,.sbc .grp{display:none}
.top{display:flex;align-items:center;gap:12px;margin:0 0 18px}.sr{flex:1;display:flex;align-items:center;gap:8px;color:var(--mut)}.sr input{border:0;background:none;margin:0;padding:8px 0;max-width:260px}
.clock{font-family:var(--mono);font-size:11px;text-align:right}.clock small{color:var(--mut)}.ib{display:none;border:1px solid var(--bd);background:var(--card);border-radius:10px;padding:8px;color:var(--tx);cursor:pointer}
.card{background:var(--card);border:1px solid var(--bd);border-radius:16px;padding:var(--pad);margin-bottom:14px}.grid{display:grid;grid-template-columns:repeat(2,1fr);gap:12px}.grid .card{margin:0}.g3{grid-template-columns:repeat(3,1fr)}
.lab{font-size:10px;font-weight:700;letter-spacing:.8px;color:var(--mut);text-transform:uppercase}.stat{font-size:23px;font-weight:800;margin-top:6px;font-family:var(--mono)}
input,select,textarea{width:100%;padding:11px 12px;border:1px solid var(--bd);background:var(--soft);color:var(--tx);border-radius:11px;font:inherit;margin:5px 0 12px}input:focus,select:focus,textarea:focus{outline:2px solid color-mix(in srgb,var(--ac) 45%,transparent);border-color:var(--ac)}
input[type=checkbox]{width:auto;margin:0 6px 0 0;accent-color:var(--ac)}label{font-size:11px;font-weight:700;color:var(--mut);text-transform:uppercase;letter-spacing:.5px}
.btn{border:0;border-radius:12px;padding:11px 16px;background:var(--ac);color:var(--on);font:inherit;font-weight:700;cursor:pointer;text-decoration:none;display:inline-flex;gap:8px;align-items:center;justify-content:center}
.btn.sec{background:var(--soft);color:var(--tx);border:1px solid var(--bd)}.btn.red{background:#ef4444;color:#fff}.btn.sm{padding:6px 11px;font-size:12px;border-radius:9px}.w{width:100%}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.row>.f{flex:1;min-width:140px}.two{display:grid;grid-template-columns:1fr 1fr;gap:0 12px}
.pill{display:inline-block;padding:3px 9px;border-radius:99px;font-size:10px;font-weight:800;background:color-mix(in srgb,var(--ac) 14%,transparent);color:var(--ac)}
.st{display:inline-block;padding:2px 8px;border-radius:6px;font-size:10px;font-weight:800;text-transform:uppercase}.st.success{background:color-mix(in srgb,var(--ok) 15%,transparent);color:var(--ok)}.st.failed{background:color-mix(in srgb,var(--bad) 13%,transparent);color:var(--bad)}.st.pending{background:#f59e0b22;color:#d97706}
.flash{background:color-mix(in srgb,var(--ac) 10%,var(--card));border:1px solid color-mix(in srgb,var(--ac) 30%,transparent);padding:11px 14px;border-radius:12px;margin-bottom:14px}
.banner{background:color-mix(in srgb,var(--ac) 7%,var(--card));border:1px solid color-mix(in srgb,var(--ac) 22%,var(--bd))}
.tw{overflow:auto}table{border-collapse:collapse;width:100%;min-width:520px}td,th{text-align:left;padding:11px 10px;border-bottom:1px solid var(--bd);vertical-align:top}th{font-size:10px;color:var(--mut);text-transform:uppercase;letter-spacing:.8px}tr:last-child td{border-bottom:0}
.pager{display:flex;gap:8px;justify-content:center;align-items:center;margin-top:14px;flex-wrap:wrap}.chart{position:relative;height:240px}
.tabs{display:inline-flex;background:var(--soft);border-radius:10px;padding:3px}.tabs button{border:0;background:none;color:var(--mut);font:inherit;font-weight:700;font-size:11px;padding:6px 12px;border-radius:8px;cursor:pointer}.tabs button.on{background:var(--ac);color:var(--on)}
.chip{display:inline-block;padding:5px 11px;border-radius:99px;border:1px solid var(--bd);background:var(--card);font-size:12px;margin:3px 4px 3px 0;text-decoration:none;cursor:pointer}.chip:hover{border-color:var(--ac);color:var(--ac)}
.mo{position:fixed;inset:0;background:#0009;display:none;align-items:center;justify-content:center;z-index:100;padding:16px}.mo.show{display:flex}.mb{background:var(--card);border-radius:18px;padding:22px;max-width:380px;width:100%;border:1px solid var(--bd)}
.tweaks{position:fixed;right:12px;bottom:12px;width:min(300px,92vw);background:var(--card);border:1px solid var(--bd);border-radius:16px;padding:16px;z-index:90;display:none;box-shadow:0 12px 40px #0003}.tweaks.show{display:block}
.seg{display:flex;gap:6px;margin:6px 0 14px}.seg button{flex:1;padding:8px;border-radius:9px;border:1px solid var(--bd);background:var(--soft);color:var(--tx);font:inherit;font-size:12px;font-weight:600;cursor:pointer}.seg button.on{background:var(--ac);color:var(--on);border-color:var(--ac)}
.sw{width:26px;height:26px;border-radius:50%;border:2px solid transparent;cursor:pointer;display:inline-block;margin-right:7px}.sw.on{border-color:var(--tx)}
.lg{display:flex;justify-content:center;align-items:center;min-height:100vh;padding:16px}.lgc{max-width:420px;width:100%}
.ov{display:none}.kb{font-family:var(--mono);background:var(--soft);border:1px solid var(--bd);border-radius:10px;padding:11px;word-break:break-all;font-size:12px;position:relative}pre.kb{white-space:pre-wrap;margin:6px 0}
.bar{height:6px;border-radius:9px;background:var(--soft);overflow:hidden}.bar i{display:block;height:100%;background:var(--ac)}
.log{border-left:3px solid var(--ac);background:var(--soft);border-radius:10px;padding:9px 12px;margin:7px 0;font-size:12px;display:grid;grid-template-columns:70px 90px 1fr;gap:8px}
@media(max-width:800px){.side{width:68px}.side .lbl,.devc,.grp{display:none}.main{margin-left:68px;padding:12px 10px 40px}.ib{display:block}.open .side{width:262px}.open .side .lbl{display:inline}.open .devc{display:block}.open .grp{display:block}.open .ov{display:block;position:fixed;inset:0;background:#0006;z-index:20}
.sbc .main{margin-left:68px}.grid.g3{grid-template-columns:1fr 1fr}.two{grid-template-columns:1fr}.log{grid-template-columns:1fr}.sr input{max-width:120px}}
"""

EARLY = """(function(){try{var L=localStorage,R=document.documentElement;R.dataset.theme=L.getItem('n_theme')||R.dataset.deftheme;R.dataset.density=L.getItem('n_density')||'comfortable';
if(window.innerWidth>800&&(L.getItem('n_sb')||'expanded')==='collapsed')R.classList.add('sbc');var a=L.getItem('n_ac');if(a){R.style.setProperty('--ac',a);var r=parseInt(a.substr(1,2),16),g=parseInt(a.substr(3,2),16),b=parseInt(a.substr(5,2),16);R.style.setProperty('--on',(.299*r+.587*g+.114*b)>160?'#1b2230':'#fff')}}catch(e){}})();"""

BASE_JS = """
const $=s=>document.querySelector(s),$$=s=>[...document.querySelectorAll(s)],R=document.documentElement,CSRF=$('meta[name=csrf]').content;
const gl=(k,d)=>{try{return localStorage.getItem(k)||d}catch(e){return d}},sl=(k,v)=>{try{localStorage.setItem(k,v)}catch(e){}};
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const api=(u,o)=>fetch(u,Object.assign({credentials:'same-origin'},o,{headers:Object.assign({'X-CSRF':CSRF,'Content-Type':'application/json'},(o||{}).headers)})).then(r=>r.json());
const ago=t=>{let d=Math.max(0,Math.floor(Date.now()/1000-t));for(const [n,u] of [[86400,'day'],[3600,'hour'],[60,'min']])if(d>=n){let v=Math.floor(d/n);return v+' '+u+(v>1&&u!='min'?'s':'')+' ago'}return 'just now'};
const hms=t=>new Date(t*1000+parseFloat(R.dataset.tz||6)*36e5).toISOString().substr(11,8);
function toast(m){let t=document.createElement('div');t.textContent=m;t.style.cssText='position:fixed;left:50%;bottom:28px;transform:translateX(-50%);background:#1b2230;color:#fff;padding:10px 16px;border-radius:12px;z-index:200;font-weight:600';document.body.appendChild(t);setTimeout(()=>t.remove(),2200)}
function cp(t){navigator.clipboard.writeText(t).then(()=>toast('Copied'),()=>toast('Copy failed'))}
function modal(h){let m=document.createElement('div');m.className='mo show';m.innerHTML='<div class="mb">'+h+'<p style="text-align:right;margin:14px 0 0"><button class="btn sec sm" type="button">Close</button></p></div>';m.onclick=e=>{if(e.target==m||e.target.tagName=='BUTTON')m.remove()};document.body.appendChild(m)}
const MK=new WeakMap();
function mask(){const on=gl('n_priv','show')==='hide',w=document.createTreeWalker($('main'),NodeFilter.SHOW_TEXT);let n;while(n=w.nextNode()){if(n.parentElement.closest('.no-mask,script,style,textarea,input,select,option'))continue;if(on){if(!MK.has(n)&&/\\d/.test(n.nodeValue)){MK.set(n,n.nodeValue);n.nodeValue=n.nodeValue.replace(/\\d/g,'\\u2022')}}else if(MK.has(n)){n.nodeValue=MK.get(n);MK.delete(n)}}}
function clock(){const d=new Date(Date.now()+parseFloat(R.dataset.tz||6)*36e5);$('#clk').textContent=d.toISOString().substr(11,8);$('#dt').textContent=String(d.getUTCDate()).padStart(2,'0')+' '+['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'][d.getUTCMonth()]}
setInterval(clock,1000);clock();
function showLogout(){$('#lo').classList.add('show');return false}
function tweaks(){$('#tw').classList.toggle('show')}
function seg(id,key,def,after){$$('#'+id+' button').forEach(b=>{b.classList.toggle('on',gl(key,def)===b.dataset.v);b.onclick=()=>{sl(key,b.dataset.v);$$('#'+id+' button').forEach(x=>x.classList.toggle('on',x===b));after&&after()}})}
function applyAll(){R.dataset.theme=gl('n_theme',R.dataset.deftheme);R.dataset.density=gl('n_density','comfortable');R.classList.toggle('sbc',innerWidth>800&&gl('n_sb','expanded')==='collapsed');
 const a=gl('n_ac','');['--ac','--on'].forEach(p=>R.style.removeProperty(p));if(a){R.style.setProperty('--ac',a);const r=parseInt(a.substr(1,2),16),g=parseInt(a.substr(3,2),16),b=parseInt(a.substr(5,2),16);R.style.setProperty('--on',(.299*r+.587*g+.114*b)>160?'#1b2230':'#fff')}
 $$('.sw').forEach(s=>s.classList.toggle('on',(s.dataset.c||'')===a));mask();if(window.onTheme)onTheme()}
seg('s_theme','n_theme',R.dataset.deftheme,applyAll);seg('s_den','n_density','comfortable',applyAll);seg('s_sb','n_sb','expanded',applyAll);seg('s_pv','n_priv','show',applyAll);
$$('.sw').forEach(s=>s.onclick=()=>{sl('n_ac',s.dataset.c||'');applyAll()});applyAll();
function cv(n){return getComputedStyle(R).getPropertyValue(n).trim()}
"""

PALETTE = ["", "#8b5cf6", "#ec4899", "#f97316", "#3b82f6", "#eab308", "#16a34a"]
NAV = [("Dashboard", "/dashboard", "grid", "dashboard", ""), ("Get Number", "/get-number", "hash", "getnum", "Dialer Panel"),
       ("Console", "/console", "terminal", "console", ""), ("Summary", "/summary", "chart", "summary", ""),
       ("Access List", "/access-list", "stack", "access", ""), ("Sender / Range", "/ranges", "hash", "ranges", ""),
       ("Access Finder", "/access-finder", "search", "finder", ""), ("Access Findings", "/findings", "globe", "findings", ""),
       ("Profile", "/profile", "user", "profile", "Account"), ("Payment", "/payments", "card", "payments", "")]


def logo_html(sz=34):
    s = S()
    if str(s["logo"]).startswith("data:image/"):
        return '<img src="%s" alt="" style="width:%dpx;height:%dpx;object-fit:contain;border-radius:9px">' % (e(s["logo"]), sz, sz)
    return '<span class="mark" style="width:%dpx;height:%dpx">%s</span>' % (sz, sz, e((s["site_name"] or "N")[:1].upper()))


def head(title, charts=False):
    s = S()
    ac, ok = hexc(s["accent"], "#ef4444"), hexc(s["ok_color"], "#16a34a")
    return ('<!doctype html><html lang="en" data-theme="%s" data-deftheme="%s" data-tz="%s"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="csrf" content="%s"><title>%s</title>'
            '<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap">'
            '<style>:root{--ac:%s;--on:%s;--ok:%s}</style><style>%s</style><script>%s</script>%s</head>') % (
        "dark" if s["theme"] == "dark" else "light", "dark" if s["theme"] == "dark" else "light", e(s["tz"]), csrf(),
        e(title + " | " + s["site_name"]), ac, on_color(ac), ok, CSS, EARLY,
        '<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>' if charts else "")


def notice(title, text):
    return head(title) + '<body><div class="lg"><div class="card lgc"><h2>%s</h2><p>%s</p><a class="btn sec" href="/logout">Sign out</a></div></div></body></html>' % (e(title), e(text))


def page(title, active, body, sub="", js="", charts=False):
    s, u, hd = S(), user() or {}, None
    hd = hid(s)
    side = '<aside class="side"><a class="brand" href="/dashboard">%s<span class="lbl">%s</span></a>' % (logo_html(), e(s["site_name"]))
    for lab, href, icn, key, grp in NAV:
        if key in hd:
            continue
        if grp:
            side += '<div class="grp">%s</div>' % grp
        side += '<a class="nav%s" href="%s" title="%s">%s<span class="lbl">%s</span></a>' % (" on" if active == key else "", href, lab, ic(icn), lab)
    side += '<a class="nav" href="#" onclick="return showLogout()">%s<span class="lbl">Logout</span></a>' % ic("out")
    side += '<button class="nav" type="button" onclick="tweaks()" style="margin-top:14px;border:1px solid var(--bd)">%s<span class="lbl">Tweaks</span></button>' % ic("cog")
    if "api" not in hd:
        side += '<a class="devc" href="/api-docs">%s<b>%s</b><span class="tg lbl" style="display:none"></span><span class="mut tiny">%s</span></a>' % (ic("code"), e(s["dev_title"]), e(s["dev_text"]))
    side += "</aside>"
    tzn = num("tz", 6)
    tzl = "UTC%+g" % tzn
    fl = session.pop("flash", "")
    nk = session.pop("newkey", "")
    flash = ('<div class="flash">%s</div>' % e(fl)) if fl else ""
    if nk:
        flash += '<div class="flash">Your new API key (shown once, copy it now):<div class="kb no-mask" style="margin-top:8px">%s</div><button class="btn sm" style="margin-top:8px" type="button" onclick="cp(\'%s\')">Copy key</button></div>' % (e(nk), e(nk))
    sw = "".join('<span class="sw" data-c="%s" style="background:%s"></span>' % (c, c or hexc(s["accent"], "#ef4444")) for c in PALETTE)
    seg = lambda i, a, b: '<div class="seg" id="%s"><button type="button" data-v="%s">%s</button><button type="button" data-v="%s">%s</button></div>' % (i, a[0], a[1], b[0], b[1])
    tw = ('<div class="tweaks" id="tw"><div class="row" style="justify-content:space-between"><b>Tweaks</b><button class="btn sec sm" type="button" onclick="tweaks()">x</button></div>'
          '<label>Theme</label>' + seg("s_theme", ("dark", "Dark"), ("light", "Light")) + '<label>Accent color</label><div style="margin:8px 0 14px">' + sw + '</div>'
          '<label>Density</label>' + seg("s_den", ("comfortable", "Comfortable"), ("compact", "Compact")) + '<label>Sidebar</label>' + seg("s_sb", ("expanded", "Expanded"), ("collapsed", "Collapsed")) +
          '<label>Privacy</label>' + seg("s_pv", ("show", "Show numbers"), ("hide", "Hide numbers")) +
          '<p class="tiny">Hide numbers replaces every digit on the page with a dot. Add the no-mask class to an element to keep it visible.</p></div>')
    lo = ('<div class="mo" id="lo"><div class="mb" style="text-align:center"><h2>Sign out?</h2><p class="mut">You are about to end this session.</p>'
          '<div class="card" style="text-align:left;font-size:12px"><b>You will lose access to:</b><br>Your dashboard and live console feed<br>Active number allocations<br>Payment and withdrawal history</div>'
          '<form method="post" action="/logout" class="row"><input type="hidden" name="_csrf" value="%s"><button class="btn red f">Yes, sign me out</button>'
          '<button class="btn sec f" type="button" onclick="document.getElementById(\'lo\').classList.remove(\'show\')">Cancel</button></form></div></div>') % csrf()
    top = ('<header class="top"><button class="ib" type="button" onclick="document.body.classList.toggle(\'open\')">%s</button>'
           '<form class="sr" action="/ranges">%s<input name="q" placeholder="Search"></form><div class="clock"><span id="clk" class="no-mask"></span><br><small class="no-mask">%s - <span id="dt"></span></small></div></header>') % (ic("menu"), ic("search", 16), tzl)
    h1 = '<h1>%s</h1><p class="mut" style="margin:0 0 16px">%s</p>' % (e(title), sub)
    return (head(title, charts) + "<body>" + side + '<div class="ov" onclick="document.body.classList.remove(\'open\')"></div><main class="main">' + top + h1 + flash + body + "</main>" + lo + tw +
            "<script>" + BASE_JS + "</script><script>" + js + "</script></body></html>")


# ---------------------------------------------------------------- login / logout
@app.get("/health")
def health(): return jsonify(ok=True, service="nord-sms-user")


@app.get("/")
def root(): return redirect("/dashboard")


def find_uid(ident):
    if "@" not in ident:
        return safe(ident)
    uid = get("email_index/" + safe(ident))
    if uid:
        return uid
    for k, v in (get("users", {}) or {}).items():
        if isinstance(v, dict) and str(v.get("email", "")).lower() == ident:
            return k
    return None


@app.route("/login", methods=["GET", "POST"])
def login():
    s, err = S(), ""
    if request.method == "POST":
        ident, pw = request.form.get("username", "").strip().lower(), request.form.get("password", "")
        k = ip() + "|" + ident
        if not ident or not pw:
            err = "Enter your email or username and password."
        elif locked(k):
            err = "Too many failed attempts. Try again in 10 minutes."
        else:
            try:
                uid = find_uid(ident)
                rec = get("users/" + uid) if uid else None
                good = False
                if isinstance(rec, dict) and rec.get("status", "active") == "active" and rec.get("password_hash"):
                    try:
                        good = check_password_hash(rec["password_hash"], pw)
                    except (TypeError, ValueError):
                        good = False
                if good:
                    _fail.pop(k, None)
                    session.clear()
                    session["uid"] = uid
                    session.permanent = bool(request.form.get("remember"))
                    csrf()
                    now = int(time.time())
                    patch("sessions/" + uid, {str(now * 1000): {"t": now, "ip": ip(), "ua": request.headers.get("User-Agent", "")[:160]}})
                    patch("users/" + uid, {"last_login": now})
                    return redirect("/dashboard")
                bad(k)
                err = "Invalid login or the account is disabled."
            except Exception:
                app.logger.exception("login failed")
                err = "Login service is temporarily unavailable. Try again shortly."
    eye = '<button type="button" class="btn sec sm" style="position:absolute;right:8px;top:9px" onclick="var p=document.getElementById(\'pw\');p.type=p.type==\'password\'?\'text\':\'password\'">Show</button>'
    body = ('<div class="lg"><main class="card lgc" style="padding:28px"><div style="text-align:center;margin-bottom:18px">%s<h1 style="margin-top:12px">%s</h1><div class="mut">%s</div></div>%s'
            '<form method="post"><input type="hidden" name="_csrf" value="%s"><label>Email or username</label><input name="username" autocomplete="username" required autofocus>'
            '<div class="row" style="justify-content:space-between"><label>Password</label><a href="#" class="ac tiny" style="font-weight:700" onclick="modal(\'%s\');return false">Forgot Password?</a></div>'
            '<div style="position:relative"><input id="pw" name="password" type="password" autocomplete="current-password" required>%s</div>'
            '<p><label style="text-transform:none;font-weight:500;font-size:13px"><input type="checkbox" name="remember"> Remember me</label></p><button class="btn w">Sign In</button></form>'
            '<p class="tiny" style="text-align:center;margin:14px 0">OR</p><button class="btn sec w" type="button" onclick="modal(\'%s\')">Sign in with Passkey</button>'
            '<p class="tiny" style="text-align:center;margin-top:16px">Accounts are created by the administrator.</p></main></div>') % (
        logo_html(48), e(s["welcome_title"]), e(s["welcome_sub"]), ('<div class="flash">%s</div>' % e(err)) if err else "", csrf(),
        e(s["forgot_msg"]).replace("'", "&#39;"), eye, e(s["passkey_msg"]).replace("'", "&#39;"))
    mini = "const $=s=>document.querySelector(s);function modal(h){let m=document.createElement('div');m.className='mo show';m.innerHTML='<div class=mb><p>'+h+'</p><button class=\"btn sec sm\">Close</button></div>';m.onclick=e=>{if(e.target==m||e.target.tagName=='BUTTON')m.remove()};document.body.appendChild(m)}"
    return head("Sign in") + "<body>" + body + "<script>" + mini + "</script></body></html>"


@app.get("/logout")
def logout_get(): return redirect("/dashboard")


@app.post("/logout")
def logout():
    session.clear()
    return redirect("/login")


# ---------------------------------------------------------------- dashboard
def spark(vals, w=120, h=26):
    mx, n = max(vals) or 1, len(vals)
    pts = " ".join("%d,%d" % (i * w / (n - 1), h - 2 - (v / mx) * (h - 4)) for i, v in enumerate(vals))
    return '<svg viewBox="0 0 %d %d" width="%d" height="%d" preserveAspectRatio="none"><polyline points="%s" fill="none" stroke="var(--ac)" stroke-width="2"/></svg>' % (w, h, w, h, pts)


@app.get("/dashboard")
@auth()
def dashboard():
    uid, u, s = session["uid"], user(), S()
    nums = sync_numbers(uid)
    st = get("stats/" + uid, {}) or {}
    t, y = st.get(dstr(0), {}) or {}, st.get(dstr(1), {}) or {}
    today = dstr(0)
    hourly, perf = [0] * 24, defaultdict(lambda: [0, 0.0])
    for n in nums.values():
        if isinstance(n, dict) and n.get("status") == "success" and day_of(n.get("created_at", 0)) == today:
            hourly[int(((n.get("created_at", 0) + num("tz", 6) * 3600) % 86400) // 3600)] += 1
            p = perf[n.get("service", "Other")]
            p[0] += 1
            p[1] += float(n.get("amount", 0))
    now, cnt, buckets = time.time(), Counter(), defaultdict(lambda: [0] * 12)
    for h in hits():
        sid, ts = str(h.get("sid", "Unknown")), tsec(h.get("time"))
        cnt[sid] += 1
        if now - ts < 900:
            buckets[sid][min(11, int((now - ts) // 75))] += 1
    trend = ""
    for i, (sid, c) in enumerate(cnt.most_common(6), 1):
        trend += '<div class="row" style="padding:9px 12px;border:1px solid var(--bd);border-radius:12px;margin:6px 0;background:var(--soft)"><span class="pill">%d</span><b class="f">%s</b><span class="tiny">%d</span>%s</div>' % (i, e(sid), c, spark(list(reversed(buckets[sid]))))
    perf_rows = "".join("<tr><td>%s</td><td>%d</td><td>%s</td></tr>" % (e(k), v[0], money(v[1])) for k, v in sorted(perf.items(), key=lambda kv: -kv[1][0])) or '<tr><td colspan="3" class="mut" style="text-align:center">No activity recorded today</td></tr>'
    name = str(u.get("first_name") or u.get("name") or u.get("username", "User")).split(" ")[0].upper()
    ann = e(s["announce_text"]).replace("\n", "<br>")
    extra = "<br>Official rate: $1 = %s BDT" % e(s["bdt_rate"])
    if s["telegram"]:
        extra += "<br>Join our Telegram: %s" % e(s["telegram"])
    body = ('<section class="card banner"><b>%s</b><p style="margin:8px 0 0">%s%s</p></section>'
            '<section class="grid"><div class="card"><div class="lab">Today revenue</div><div class="stat">%s</div><div class="tiny">Earnings from successful OTPs</div></div>'
            '<div class="card"><div class="lab">Today OTPs</div><div class="stat">%d</div><div class="tiny">Total successful verifications</div></div>'
            '<div class="card"><div class="lab">Yesterday revenue</div><div class="stat">%s</div><div class="tiny">Previous day performance</div></div>'
            '<div class="card"><div class="lab">Yesterday OTPs</div><div class="stat">%d</div><div class="tiny">Completed verifications</div></div></section>'
            '<section class="card" style="margin-top:14px"><div class="row" style="justify-content:space-between"><h2>Hourly traffic</h2><span class="pill">Live</span></div><div class="chart"><canvas id="hc"></canvas></div></section>'
            '<section class="card"><h2>Your top performers</h2><div class="tw"><table><tr><th>Service</th><th>Volume</th><th>Earnings</th></tr>%s</table></div></section>'
            '<section class="card"><div class="row" style="justify-content:space-between"><h2>Global trending</h2><span class="pill">Live</span></div>%s</section>') % (
        e(s["announce_title"]), ann, extra, money(t.get("amount", 0)), int(t.get("success", 0)), money(y.get("amount", 0)), int(y.get("success", 0)), perf_rows, trend or '<p class="mut">No console activity yet.</p>')
    js = ("const H=%s;let ch;function draw(){if(ch)ch.destroy();ch=new Chart($('#hc'),{type:'line',data:{labels:H.map((_,i)=>String(i).padStart(2,'0')+':00'),datasets:[{data:H,borderColor:cv('--ac'),backgroundColor:cv('--ac')+'22',fill:true,tension:.35,pointRadius:2}]},"
          "options:{maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{y:{beginAtZero:true,ticks:{precision:0}},x:{grid:{display:false}}}}})}window.onTheme=draw;draw();") % jd(hourly)
    return page_html_title(name, body, js)


def page_html_title(name, body, js):
    out = page("Welcome back", "dashboard", body, "Here is what is happening with your account today.", js, True)
    return out.replace("<h1>Welcome back</h1>", "<h1>Welcome back, <span class=\"ac\">%s</span>!</h1>" % e(name), 1)


# ---------------------------------------------------------------- get number
@app.get("/get-number")
@auth("getnum")
def get_number():
    sids = sorted({str(x.get("sid", "")) for x in svc() if x.get("sid")}, key=str.lower)
    body = ('<section class="card"><div class="row" style="justify-content:space-between"><label style="color:var(--ac)">Enter number range</label><div class="row"><div class="tabs" id="tb"><button type="button" data-t="r" class="on">RANGE</button><button type="button" data-t="s">SEARCH</button><button type="button" data-t="a">ACCESS</button></div>'
            '<label style="text-transform:none;font-weight:700;color:var(--ac)"><input type="checkbox" id="sync" checked> Sync mode</label></div></div>'
            '<div id="p_r"><input id="rg" class="mono" placeholder="e.g., 88017XXX (type the trailing X\'s yourself)" autocomplete="off"></div>'
            '<div id="p_s" style="display:none"><input id="sq" placeholder="Search sender ID or range" autocomplete="off"><div id="sres"></div></div>'
            '<div id="p_a" style="display:none"><select id="asel"><option value="">Select sender</option>%s</select><div id="ares"></div></div>'
            '<p class="tiny" id="syncn">Sync is on: this range mirrors across your tabs and devices with sync enabled.</p>'
            '<div class="row" style="justify-content:space-between"><div class="row"><label style="text-transform:none;font-weight:500;font-size:13px"><input type="checkbox" id="nat" checked> National format</label>'
            '<label style="text-transform:none;font-weight:500;font-size:13px"><input type="checkbox" id="rm" checked> Remove (+)</label></div><button class="btn" id="go" type="button">Get number</button></div></section>'
            '<button class="btn sec w" type="button" id="fl" style="margin-bottom:12px">Show filters and stats <span class="pill" id="tot">0</span></button>'
            '<section class="card" id="fbox" style="display:none"><div class="row"><div class="f"><label>Status</label><select id="fs"><option value="">All</option><option>pending</option><option>success</option><option>failed</option></select></div><div class="f" id="stx"></div></div></section>'
            '<section class="card"><div class="row" style="justify-content:space-between"><span class="tiny" id="rng"></span><button class="btn sec sm" type="button" id="rf">Refresh</button></div>'
            '<div class="tw"><table><tr><th>Number info</th><th>Country / operator</th><th style="text-align:right">Activity</th></tr><tbody id="tbd"></tbody></table></div>'
            '<div class="pager"><button class="btn sec sm" id="pv" type="button">Prev</button><span id="pg" class="tiny"></span><button class="btn sec sm" id="nx" type="button">Next</button></div></section>') % "".join('<option>%s</option>' % e(x) for x in sids[:3000])
    js = """
let pg=1,rows=[],busy=false,timer;const O={nat:gl('n_nat','1')==='1',rm:gl('n_rm','1')==='1'};$('#nat').checked=O.nat;$('#rm').checked=O.rm;
const q0=new URLSearchParams(location.search).get('range');if(q0)$('#rg').value=q0;else if(gl('nord_range',''))$('#rg').value=gl('nord_range','');
$('#nat').onchange=e=>{O.nat=e.target.checked;sl('n_nat',O.nat?'1':'0');draw()};$('#rm').onchange=e=>{O.rm=e.target.checked;sl('n_rm',O.rm?'1':'0');draw()};
$('#rg').oninput=e=>{if($('#sync').checked)sl('nord_range',e.target.value)};addEventListener('storage',e=>{if(e.key==='nord_range'&&$('#sync').checked)$('#rg').value=e.newValue||''});
$('#sync').onchange=e=>{$('#syncn').style.display=e.target.checked?'':'none'};
$$('#tb button').forEach(b=>b.onclick=()=>{$$('#tb button').forEach(x=>x.classList.toggle('on',x===b));['r','s','a'].forEach(k=>$('#p_'+k).style.display=k===b.dataset.t?'':'none')});
function pick(r){$('#rg').value=r;if($('#sync').checked)sl('nord_range',r);$$('#tb button')[0].click()}
function chips(l){return l.length?l.map(x=>'<span class="chip mono" onclick="pick(\\''+esc(x.range)+'\\')">'+esc(x.sid)+' '+esc(x.range)+'</span>').join(''):'<p class="mut">No matches.</p>'}
let st;$('#sq').oninput=e=>{clearTimeout(st);st=setTimeout(()=>fetch('/ranges/json?q='+encodeURIComponent(e.target.value)).then(r=>r.json()).then(d=>$('#sres').innerHTML=chips(d)),300)};
$('#asel').onchange=e=>fetch('/ranges/json?sid='+encodeURIComponent(e.target.value)).then(r=>r.json()).then(d=>$('#ares').innerHTML=chips(d));
$('#fl').onclick=()=>{let b=$('#fbox');b.style.display=b.style.display==='none'?'':'none'};$('#fs').onchange=draw;
function num(r){return O.nat?r.national:(O.rm?r.no:r.full)}
function draw(){const f=$('#fs').value;let l=rows.filter(r=>!f||r.status===f);
 $('#tbd').innerHTML=l.map(r=>'<tr><td><div class="mono no-mask-x"><b>'+esc(num(r))+'</b></div><span class="st '+r.status+'">'+r.status+'</span>'+(r.otp?'<div class="row" style="margin-top:6px"><span class="kb" style="padding:4px 9px">'+esc(r.otp)+'</span><button class="btn sec sm" type="button" onclick="cp(\\''+esc(r.otp)+'\\')">Copy</button></div>':'')+'</td><td>'+esc(r.country)+'<div class="tiny">'+esc(r.operator||'')+'</div></td><td style="text-align:right" class="tiny">'+ago(r.t)+'</td></tr>').join('')||'<tr><td colspan="3" class="mut" style="text-align:center">No numbers yet. Enter a range and press Get number.</td></tr>';
 mask()}
function load(){fetch('/get-number/data?page='+pg).then(r=>r.json()).then(d=>{if(d.error)return;rows=d.rows;$('#tot').textContent=d.total;$('#pg').textContent='Page '+d.page+' of '+d.pages;$('#rng').textContent=d.total?('Showing '+((d.page-1)*25+1)+'-'+Math.min(d.total,d.page*25)+' of '+d.total):'';
 $('#stx').innerHTML='<label>Stats</label><div class="tiny" style="margin-top:12px">Pending '+d.counts.pending+' / Success '+d.counts.success+' / Failed '+d.counts.failed+'</div>';draw();clearTimeout(timer);timer=setTimeout(load,d.counts.pending?5000:20000)})}
$('#pv').onclick=()=>{if(pg>1){pg--;load()}};$('#nx').onclick=()=>{pg++;load()};$('#rf').onclick=load;
$('#go').onclick=()=>{if(busy)return;const v=$('#rg').value.trim();if(!v.replace(/\\D/g,'')){toast('Enter a range first');return}busy=true;
 api('/get-number/allocate',{method:'POST',body:JSON.stringify({range:v})}).then(d=>{busy=false;toast(d.ok?'Number allocated':(d.message||'No number available'));pg=1;load()}).catch(()=>{busy=false;toast('Request failed')})};
load();
"""
    return page("Get Number", "getnum", body, "Allocate numbers from a prefix range and watch incoming OTPs.", js)


@app.post("/get-number/allocate")
@auth("getnum", js=True)
def allocate():
    rid = digits((request.get_json(silent=True) or {}).get("range"))
    if not rid:
        return jsonify(ok=False, message="Enter a range first")
    d, st = upstream("POST", "getnum", {"rid": rid})
    rec = record_number(session["uid"], d)
    if rec:
        return jsonify(ok=True)
    msg = d.get("message") if isinstance(d, dict) else ""
    return jsonify(ok=False, message=str(msg or "No number available")[:160])


@app.get("/get-number/data")
@auth("getnum", js=True)
def number_data():
    nums = sync_numbers(session["uid"])
    items = sorted(((k, v) for k, v in nums.items() if isinstance(v, dict)), key=lambda kv: kv[0], reverse=True)
    pgn = max(1, int(request.args.get("page", 1) or 1))
    pages = max(1, (len(items) + 24) // 25)
    pgn = min(pgn, pages)
    rows = [{"id": k, "no": v.get("number", ""), "national": v.get("national") or v.get("number", ""), "full": v.get("full") or "+" + str(v.get("number", "")),
             "country": v.get("country", ""), "operator": v.get("operator", ""), "status": v.get("status", "pending"), "otp": v.get("otp", ""), "t": v.get("created_at", 0)}
            for k, v in items[(pgn - 1) * 25:pgn * 25]]
    c = Counter(v.get("status", "pending") for _, v in items)
    return jsonify(rows=rows, total=len(items), page=pgn, pages=pages, counts={"pending": c["pending"], "success": c["success"], "failed": c["failed"]})


# ---------------------------------------------------------------- console
@app.get("/console")
@auth("console")
def console():
    body = ('<section class="card"><h2>Top apps</h2><div class="chart"><canvas id="c1"></canvas></div><div id="l1"></div></section>'
            '<section class="card"><h2>Carrier distribution</h2><div class="chart"><canvas id="c2"></canvas></div><div id="l2"></div></section>'
            '<section class="card"><div class="row" style="justify-content:space-between"><div class="row"><b class="mono">Live console</b><span class="pill">Live</span></div>'
            '<div class="row"><input id="ft" placeholder="Filter logs (sender, operator)" style="margin:0;width:200px"><span class="tiny mono" id="nu"></span></div></div><div id="lg" style="margin-top:12px"></div></section>')
    js = """
const COL=()=>[cv('--ac'),'#3b82f6','#8b5cf6','#eab308','#f97316','#14b8a6'];let c1,c2,D=null,left=5;
function legend(id,l,tot){$(id).innerHTML=l.map((x,i)=>'<div class="row" style="padding:5px 0"><i style="width:10px;height:10px;border-radius:3px;background:'+COL()[i%6]+'"></i><span class="f">'+esc(x[0])+'</span><b class="mono">'+x[1]+'</b><span class="tiny" style="width:40px;text-align:right">'+Math.round(x[1]*100/(tot||1))+'%</span></div>').join('')}
function draw(){if(!D)return;if(c1)c1.destroy();if(c2)c2.destroy();
 c1=new Chart($('#c1'),{type:'bar',data:{labels:D.apps.map(x=>x[0]),datasets:[{data:D.apps.map(x=>x[1]),backgroundColor:COL(),borderRadius:6}]},options:{maintainAspectRatio:false,plugins:{legend:{display:false}},scales:{y:{beginAtZero:true,ticks:{precision:0}},x:{grid:{display:false}}}}});
 c2=new Chart($('#c2'),{type:'doughnut',data:{labels:D.car.map(x=>x[0]),datasets:[{data:D.car.map(x=>x[1]),backgroundColor:COL(),borderWidth:0}]},options:{maintainAspectRatio:false,cutout:'68%',plugins:{legend:{display:false}}}});
 legend('#l1',D.apps,D.total);legend('#l2',D.car,D.total);rows()}
function rows(){const f=$('#ft').value.toLowerCase();$('#lg').innerHTML=D.rows.filter(r=>!f||(r.sid+r.op+r.country+r.msg).toLowerCase().includes(f)).map(r=>'<div class="log"><span class="mono tiny">'+hms(r.t)+'</span><span><b style="font-size:11px">'+esc(r.op||r.country)+'</b><div class="tiny">'+esc(r.country)+'</div></span><span><b class="ac">'+esc(r.sid)+'</b> <span class="tiny mono">'+esc(r.range)+'</span><div>'+esc(r.msg)+'</div></span></div>').join('')||'<p class="mut">No console data.</p>';mask()}
function load(){fetch('/console/data').then(r=>r.json()).then(d=>{if(d.error)return;D=d;draw()})}
$('#ft').oninput=rows;window.onTheme=draw;load();setInterval(()=>{left--;if(left<=0){left=5;load()}$('#nu').textContent='Next update: '+left+'s'},1000);
"""
    return page("Live Console", "console", body, "Streaming OTP messages with carrier and app distribution charts.", js, True)


@app.get("/console/data")
@auth("console", js=True)
def console_data():
    rows = []
    for h in hits():
        rg = str(h.get("range", ""))
        rows.append({"t": tsec(h.get("time")), "sid": str(h.get("sid", "")), "range": rg, "msg": maskn(h.get("message", ""))[:200],
                     "country": h.get("country") or country(rg), "op": h.get("operator") or h.get("carrier") or ""})
    rows.sort(key=lambda r: -r["t"])
    apps = Counter(r["sid"] or "Unknown" for r in rows).most_common(5)
    car = Counter((r["op"] or r["country"]) for r in rows).most_common(5)
    return jsonify(rows=rows[:100], apps=apps, car=car, total=len(rows))


# ---------------------------------------------------------------- summary
def period(r):
    n = {"today": 1, "yesterday": 1, "7": 7, "30": 30}.get(r)
    off = 1 if r == "yesterday" else 0
    if r == "month":
        n = now_local().day
    n = n or 7
    cur = [dstr(off + i) for i in range(n - 1, -1, -1)]
    prev = [dstr(off + n + i) for i in range(n - 1, -1, -1)]
    return cur, prev


def agg(st, days):
    a = {"alloc": 0, "success": 0, "failed": 0, "amount": 0.0}
    for d in days:
        x = st.get(d, {}) or {}
        a["alloc"] += int(x.get("alloc", 0))
        a["success"] += int(x.get("success", 0))
        a["failed"] += int(x.get("failed", 0))
        a["amount"] += float(x.get("amount", 0))
    return a


def delta(c, p, pp=False):
    if pp:
        return "%+.2fpp vs prev" % (c - p)
    return "%+d%% vs prev" % (100 if p == 0 and c > 0 else (0 if p == 0 else round((c - p) * 100 / p)))


@app.get("/summary")
@auth("summary")
def summary():
    uid, r = session["uid"], request.args.get("range", "7")
    r = r if r in ("today", "yesterday", "7", "30", "month") else "7"
    sync_numbers(uid)
    st = get("stats/" + uid, {}) or {}
    cur, prev = period(r)
    a, b = agg(st, cur), agg(st, prev)
    rate = lambda x: x["success"] * 100 / x["alloc"] if x["alloc"] else 0
    days = [{"d": d, **{k: float((st.get(d, {}) or {}).get(k, 0)) for k in ("alloc", "success", "failed", "amount")}} for d in cur]
    trs = "".join('<tr><td class="mono">%s</td><td>%d</td><td style="color:var(--ok)">%d</td><td style="color:var(--bad)">%d</td><td>%.2f%%</td><td class="mono">%s</td></tr>' % (
        x["d"], x["alloc"], x["success"], x["failed"], x["success"] * 100 / x["alloc"] if x["alloc"] else 0, money(x["amount"])) for x in days)
    opts = "".join('<option value="%s"%s>%s</option>' % (k, " selected" if k == r else "", v) for k, v in (("today", "Today"), ("yesterday", "Yesterday"), ("7", "Last 7 days"), ("30", "Last 30 days"), ("month", "This month")))
    body = ('<section class="card row" style="justify-content:space-between"><b>Date range</b><select style="width:auto;margin:0" onchange="location=\'?range=\'+this.value">%s</select></section>'
            '<section class="grid"><div class="card"><div class="lab">Total allocation</div><div class="stat">%d</div><div class="tiny ac">%s</div></div>'
            '<div class="card"><div class="lab">Success rate</div><div class="stat">%.2f%%</div><div class="tiny ac">%s</div></div>'
            '<div class="card"><div class="lab">Total earnings</div><div class="stat">%s</div><div class="tiny ac">%s</div></div>'
            '<div class="card"><div class="lab">Total success</div><div class="stat">%d</div><div class="tiny">out of %d</div></div></section>'
            '<section class="card" style="margin-top:14px"><h2>Success vs failed trends</h2><div class="chart"><canvas id="a"></canvas></div></section>'
            '<section class="card"><h2>Earnings overview</h2><div class="chart"><canvas id="b"></canvas></div></section>'
            '<section class="card"><div class="row" style="justify-content:space-between"><h2>Detailed report</h2><a class="btn sec sm" href="/summary/csv?range=%s">Download CSV</a></div><div class="tw"><table><tr><th>Date</th><th>Allocation</th><th>Success</th><th>Failed</th><th>Rate</th><th>Amount</th></tr>%s'
            '<tr style="font-weight:800"><td>Total</td><td>%d</td><td>%d</td><td>%d</td><td>%.2f%%</td><td class="mono">%s</td></tr></table></div></section>') % (
        opts, a["alloc"], delta(a["alloc"], b["alloc"]), rate(a), delta(rate(a), rate(b), True), money(a["amount"]), delta(a["amount"], b["amount"]), a["success"], a["alloc"], r, trs,
        a["alloc"], a["success"], a["failed"], rate(a), money(a["amount"]))
    js = ("const D=%s;let A,B;function draw(){if(A)A.destroy();if(B)B.destroy();const L=D.map(x=>x.d.substr(5));"
          "A=new Chart($('#a'),{type:'line',data:{labels:L,datasets:[{label:'Success',data:D.map(x=>x.success),borderColor:cv('--ok'),tension:.35},{label:'Failed',data:D.map(x=>x.failed),borderColor:cv('--bad'),tension:.35}]},options:{maintainAspectRatio:false,scales:{y:{beginAtZero:true,ticks:{precision:0}}}}});"
          "B=new Chart($('#b'),{type:'bar',data:{labels:L,datasets:[{label:'Earnings',data:D.map(x=>x.amount),backgroundColor:cv('--ac'),borderRadius:6}]},options:{maintainAspectRatio:false,plugins:{legend:{display:false}}}})}window.onTheme=draw;draw();") % jd(days)
    return page("Summary Dashboard", "summary", body, "Performance metrics and financial overview.", js, True)


@app.get("/summary/csv")
@auth("summary")
def summary_csv():
    st = get("stats/" + session["uid"], {}) or {}
    cur, _ = period(request.args.get("range", "7"))
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["date", "allocation", "success", "failed", "rate_percent", "amount_usd"])
    for d in cur:
        x = st.get(d, {}) or {}
        al, su = int(x.get("alloc", 0)), int(x.get("success", 0))
        w.writerow([d, al, su, int(x.get("failed", 0)), round(su * 100 / al, 2) if al else 0, round(float(x.get("amount", 0)), 4)])
    return Response(buf.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=nord-summary.csv"})


# ---------------------------------------------------------------- access pages
@app.get("/access-list")
@auth("access")
def access_list():
    s = S()
    if s["access_mode"] != "open":
        body = '<div style="filter:blur(4px);opacity:.5;pointer-events:none" class="card"><h2>Access list</h2><p>Group access and active ranges.</p></div>'
        body += '<div class="mo show"><div class="mb" style="text-align:center"><h2>Coming soon</h2><p class="mut">%s</p><a class="btn sec" href="/dashboard">Back to dashboard</a></div></div>' % e(s["access_msg"])
        return page("Access List", "access", body, "Group access and active ranges.")
    rows = "".join('<tr><td><b>%s</b></td><td>%d</td><td class="mono">%s</td></tr>' % (e(x.get("sid", "")), len(x.get("ranges") or []), e(", ".join(str(r) for r in (x.get("ranges") or [])[:8]))) for x in svc()[:500])
    return page("Access List", "access", '<section class="card"><div class="tw"><table><tr><th>Sender ID</th><th>Ranges</th><th>Sample</th></tr>%s</table></div></section>' % (rows or '<tr><td colspan="3">No access data.</td></tr>'), "Group access and active ranges.")


@app.get("/ranges/json")
@auth(js=True)
def ranges_json():
    q, sid = request.args.get("q", "").lower().strip()[:40], request.args.get("sid", "")
    out = [r for r in all_ranges() if (sid and r[0] == sid) or (q and (q in r[0].lower() or q in r[1].lower()))]
    return jsonify([{"sid": a, "range": b} for a, b in out[:40]])


@app.get("/ranges")
@auth("ranges")
def ranges():
    q = request.args.get("q", "").lower().strip()[:40]
    rows = [r for r in all_ranges() if not q or q in r[0].lower() or q in r[1].lower()]
    pgn = max(1, int(request.args.get("p", 1) or 1))
    pages = max(1, (len(rows) + 14) // 15)
    pgn = min(pgn, pages)
    tr = "".join('<tr><td>%s</td><td class="mono"><a href="/get-number?range=%s">%s</a></td></tr>' % (e(a), e(digits(b)), e(b)) for a, b in rows[(pgn - 1) * 15:pgn * 15])
    lk = lambda p, t, on=True: ('<a class="btn sec sm" href="?q=%s&p=%d">%s</a>' % (e(q), p, t)) if on else '<span class="btn sec sm" style="opacity:.4">%s</span>' % t
    body = ('<section class="card"><form class="row" style="justify-content:space-between"><input name="q" value="%s" placeholder="Search sender ID or range..." style="max-width:360px;margin:0"><span class="tiny">%s results</span></form></section>'
            '<section class="card"><div class="tw"><table><tr><th>Sender ID</th><th>Range</th></tr>%s</table></div><div class="pager">%s%s<span class="tiny">Page %d of %d</span>%s%s</div></section>') % (
        e(q), format(len(rows), ","), tr or '<tr><td colspan="2" class="mut">No results.</td></tr>', lk(1, "First", pgn > 1), lk(pgn - 1, "Prev", pgn > 1), pgn, pages, lk(pgn + 1, "Next", pgn < pages), lk(pages, "Last", pgn < pages))
    return page("Sender ID & Range", "ranges", body, "Search by sender ID or range. Ranges show the number prefix ending in XXX.")


@app.get("/access-finder")
@auth("finder")
def access_finder():
    s, q = S(), request.args.get("q", "").strip()
    res = ""
    if q:
        if not re.fullmatch(r"[A-Za-z0-9 ._+\-]{1,40}", q):
            res = '<div class="flash">Use letters, numbers, spaces and . _ + - only (max 40).</div>'
        else:
            found = [x for x in svc() if q.lower() in str(x.get("sid", "")).lower()]
            for x in found[:10]:
                by = defaultdict(list)
                for r in (x.get("ranges") or []):
                    by[country(r)].append(str(r))
                inner = "".join('<div style="margin:10px 0"><b>%s</b> <span class="tiny">%d ranges</span><div>%s</div></div>' % (
                    e(c), len(v), "".join('<a class="chip mono" href="/get-number?range=%s">%s</a>' % (e(digits(r)), e(r)) for r in v[:30])) for c, v in sorted(by.items(), key=lambda kv: -len(kv[1])))
                res += '<section class="card"><h2>%s</h2>%s</section>' % (e(x.get("sid", "")), inner or '<p class="mut">No live ranges.</p>')
            res = res or '<section class="card" style="text-align:center"><b>No live ranges found for this sender</b></section>'
    else:
        res = ('<section class="card" style="text-align:center;padding:30px"><b>Find where a sender is live</b><p class="mut">Search a sender ID to get its countries and ranges.</p>%s</section>' %
               "".join('<a class="chip" href="/access-finder?q=%s">%s</a>' % (x, x) for x in ("facebook", "google", "epicgame")))
    body = ('<section class="card"><form class="row"><div class="f"><label>Sender ID</label><input name="q" value="%s" placeholder="e.g. facebook, google, epicgame" maxlength="40" required></div><button class="btn" style="margin-top:6px">Search</button></form></section>%s') % (e(q), res)
    t = 'Access Finder <span class="pill">by %s</span>' % e(s["badge_text"])
    out = page("Access Finder", "finder", body, "Type a sender ID to find the countries and ranges where it is live.")
    return out.replace("<h1>Access Finder</h1>", '<h1>%s <a class="btn sec sm" style="float:right" href="/findings">Public reports</a></h1>' % t.replace("Access Finder", "Access Finder", 1), 1)


@app.get("/findings")
@auth("findings")
def findings():
    s = S()
    items = sorted(((str(x.get("sid", "")), tsec(x.get("last_at"))) for x in svc() if x.get("sid")), key=lambda t: t[0].lower())
    out, cur = "", None
    for sid, ts in items:
        L = sid[0].upper() if sid[0].isalpha() else "#"
        if L != cur:
            cur = L
            out += '<div class="tiny ac" style="font-weight:800;margin:14px 0 4px">%s</div>' % e(L)
        out += '<a class="row it" href="/access-finder?q=%s" style="text-decoration:none;border:1px solid var(--bd);border-radius:12px;padding:11px 14px;margin:5px 0;background:var(--card)" data-s="%s"><b class="f">%s</b><span class="tiny">%s</span></a>' % (e(sid), e(sid.lower()), e(sid), ("Updated " + ago(ts)) if ts else "")
    body = '<section class="card"><label>Filter</label><input id="fi" placeholder="Filter by sender"></section>' + (out or '<p class="mut">No senders yet.</p>')
    js = "$('#fi').oninput=e=>{const v=e.target.value.toLowerCase();$$('.it').forEach(x=>x.style.display=x.dataset.s.includes(v)?'':'none')}"
    page_out = page("Access Findings", "findings", body, "Public reports: senders with live ranges, A to Z.", js)
    return page_out.replace("<h1>Access Findings</h1>", '<h1>Access Findings <span class="pill">by %s</span> <a class="btn sec sm" style="float:right" href="/access-finder">Search a sender</a></h1>' % e(s["badge_text"]), 1)


# ---------------------------------------------------------------- profile
FIELDS = ("first_name", "last_name", "bio", "country", "city", "birth", "timezone", "address", "telegram", "notify_channel")


@app.route("/profile", methods=["GET", "POST"])
@auth("profile")
def profile():
    uid, u = session["uid"], user()
    if request.method == "POST":
        act = request.form.get("action", "save")
        if act == "save":
            upd = {k: request.form.get(k, "").strip()[:500] for k in FIELDS}
            upd["name"] = ("%s %s" % (upd["first_name"], upd["last_name"])).strip() or u.get("name", "")
            upd["notify_enabled"] = bool(request.form.get("notify_enabled"))
            patch("users/" + uid, upd)
            session["flash"] = "Profile saved."
        elif act in ("regen", "revoke"):
            if not api_on(u):
                session["flash"] = "Your API has been locked. Contact your admin for unlock."
            else:
                if u.get("api_key_hash"):
                    db("api_keys/" + u["api_key_hash"], "DELETE")
                if act == "regen":
                    key = "nord_" + secrets.token_urlsafe(32)
                    patch("users/" + uid, {"api_key": key, "api_key_hash": sha(key), "api_key_created": int(time.time())})
                    put("api_keys/" + sha(key), uid)
                    session["flash"] = "New API key generated."
                else:
                    patch("users/" + uid, {"api_key": "", "api_key_hash": ""})
                    session["flash"] = "API key revoked."
        return redirect("/profile")
    ss = get("sessions/" + uid, {}, {"orderBy": '"$key"', "limitToLast": 5}) or {}
    srows = "".join("<tr><td>%s</td><td class=\"mono\">%s</td><td class=\"tiny\">%s</td></tr>" % (
        datetime.fromtimestamp(v.get("t", 0), timezone.utc).strftime("%Y-%m-%d %H:%M"), e(v.get("ip", "")), e(v.get("ua", ""))) for _, v in sorted(ss.items(), reverse=True) if isinstance(v, dict))
    f = lambda k: e(u.get(k, ""))
    base = (PUBLIC or request.url_root.rstrip("/")) + "/api"
    nc = u.get("notify_channel", "Email")
    kc = ("Created " + datetime.fromtimestamp(u["api_key_created"], timezone.utc).strftime("%Y-%m-%d %H:%M UTC")) if u.get("api_key_created") else "No API key yet"
    last = datetime.fromtimestamp(u["last_login"], timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if u.get("last_login") else "-"
    since = datetime.fromtimestamp(u.get("created_at", 0), timezone.utc).strftime("%b %Y") if u.get("created_at") else "-"
    if api_on(u):
        k = str(u.get("api_key") or "")
        if k:
            keybox = ('<div class="kb no-mask">%s</div><button class="btn sec sm" style="margin-top:8px" type="button" onclick="cp(\'%s\')">Copy key</button>') % (e(k), e(k))
        else:
            keybox = '<div class="kb no-mask">No API key yet. Press Regenerate to create one.</div>'
        api_card = ('<section class="card"><h2>API keys</h2>%s<p class="tiny">%s</p><label>Your API base URL</label><div class="kb no-mask">%s</div>'
                    '<form method="post" class="row" style="margin-top:12px"><input type="hidden" name="_csrf" value="%s"><button class="btn sec f" name="action" value="regen" onclick="return confirm(\'Generate a new key? The old key will stop working.\')">Regenerate</button></form>'
                    '<p class="tiny">Send the key in the mauthapi header. Regenerating invalidates the old key.</p></section>') % (keybox, kc, e(base), csrf())
    else:
        api_card = ('<section class="card"><h2>API keys</h2><div class="flash" style="margin:0">Your API has been locked. Contact your admin for unlock.</div></section>')
    body = ('<section class="grid"><div class="card"><div class="lab">Welcome back</div><h2 style="font-size:20px;margin:6px 0">%s</h2><div class="tiny">Last login: %s</div></div>'
            '<div class="card"><div class="row" style="justify-content:space-between"><b>Account overview</b><span class="pill">%s</span></div><div class="card banner" style="margin:10px 0"><div class="lab">Lifetime earning</div><div class="stat">%s</div></div>'
            '<div class="row"><div class="f"><div class="lab">Member since</div>%s</div><div class="f"><div class="lab">Public UID</div><span class="mono">%s</span></div></div></div></section>'
            '<form method="post" class="card" style="margin-top:14px"><input type="hidden" name="_csrf" value="%s"><input type="hidden" name="action" value="save"><h2>Personal information</h2>'
            '<div class="two"><div><label>First name</label><input name="first_name" value="%s"></div><div><label>Last name</label><input name="last_name" value="%s"></div>'
            '<div><label>Email (read-only)</label><input value="%s" disabled></div><div><label>Phone (read-only)</label><input value="%s" disabled></div></div>'
            '<label>Bio</label><textarea name="bio" rows="3">%s</textarea><div class="two"><div><label>Country</label><input name="country" value="%s"></div><div><label>City</label><input name="city" value="%s"></div>'
            '<div><label>Birth date</label><input type="date" name="birth" value="%s"></div><div><label>Timezone</label><input name="timezone" value="%s" placeholder="Asia/Dhaka"></div></div>'
            '<label>Address</label><textarea name="address" rows="2">%s</textarea><label>Telegram username</label><input name="telegram" value="%s">'
            '<div class="two"><div><label>Notification channel</label><select name="notify_channel"><option%s>Email</option><option%s>Telegram</option></select></div><div><label>Notifications</label><p><input type="checkbox" name="notify_enabled"%s> Enabled</p></div></div>'
            '<div class="row" style="justify-content:flex-end"><a class="btn sec" href="/profile">Cancel</a><button class="btn">Save changes</button></div></form>'
            '<section class="card"><h2>Security status</h2><div class="row" style="justify-content:space-between;padding:6px 0"><span>2 step (login)</span><span class="tiny">Coming soon</span></div><div class="row" style="justify-content:space-between;padding:6px 0"><span>2 step (payments)</span><span class="tiny">Coming soon</span></div></section>'
            '%s'
            '<section class="card"><h2>Sessions</h2><div class="tw"><table><tr><th>When (UTC)</th><th>IP</th><th>Device</th></tr>%s</table></div></section>') % (
        e(u.get("name") or u.get("username", "")), last, "ACTIVE", money(u.get("lifetime_earning", 0)), since, e(uid.upper()[:12]), csrf(),
        f("first_name"), f("last_name"), f("email"), f("phone"), f("bio"), f("country"), f("city"), f("birth"), f("timezone"), f("address"), f("telegram"),
        " selected" if nc == "Email" else "", " selected" if nc == "Telegram" else "", " checked" if u.get("notify_enabled", True) else "",
        api_card, srows)
    return page("Profile", "profile", body, "Manage personal info, security and API keys.")


# ---------------------------------------------------------------- payments
@app.get("/payments")
@auth("payments")
def payments():
    uid, u, s = session["uid"], user(), S()
    gws = {k: v for k, v in gateways().items() if isinstance(v, dict) and flag(v.get("enabled", 1))}
    addr = get("addresses/" + uid, {}) or {}
    wds = get("withdrawals/" + uid, {}) or {}
    step = num("wd_step", 0.5)
    notices = "".join('<div class="card" style="background:var(--soft);max-width:380px"><b>%s</b><p class="tiny">%s</p><span class="mono tiny">Min: %s &nbsp; Max: %s</span></div>' % (e(v.get("name")), e(v.get("desc", "")), money(v.get("min", 0)), money(v.get("max", 0))) for v in gws.values())
    arows = "".join('<div class="row card" style="padding:12px;background:var(--soft);justify-content:space-between"><div><b>%s</b><div class="mono tiny">%s</div></div><div class="row"><button class="btn sec sm" type="button" onclick="view(\'%s\')">View</button>'
                    '<form method="post" action="/payments/address/delete" onsubmit="return confirm(\'Delete this address?\')"><input type="hidden" name="_csrf" value="%s"><input type="hidden" name="id" value="%s"><button class="btn red sm">Delete</button></form></div></div>' % (
                        e(a.get("gateway_name")), e(a.get("label", "")), e(k), csrf(), e(k)) for k, a in addr.items() if isinstance(a, dict))
    wopts = "".join('<option value="%s">%s - %s</option>' % (e(k), e(a.get("gateway_name")), e(a.get("label", ""))) for k, a in addr.items() if isinstance(a, dict))
    hrows = "".join('<tr><td class="tiny">%s</td><td>%s</td><td class="tiny">%s</td><td class="mono">%s</td><td class="mono tiny no-mask">%s</td><td><span class="st %s">%s</span></td></tr>' % (
        datetime.fromtimestamp(w.get("created_at", 0), timezone.utc).strftime("%Y-%m-%d %H:%M"), e(w.get("gateway_name")), e(w.get("label", "")), money(w.get("amount", 0)), e(w.get("txid", "")),
        "success" if w.get("status") == "approved" else ("failed" if w.get("status") == "rejected" else "pending"), e(w.get("status", "pending"))) for _, w in sorted(wds.items(), reverse=True) if isinstance(w, dict))
    body = ('<section class="card"><h2>Payment notices and limits</h2><div class="row">%s</div></section><section class="card"><div class="lab ac">Available balance</div><div class="stat">%s</div></section>'
            '<section class="card"><h2>Payment addresses</h2><p class="tiny">Save the wallets or mobile-money accounts you want to withdraw to. The required fields change based on the gateway.</p>'
            '<form method="post" action="/payments/address/add" class="card" style="background:var(--soft)"><input type="hidden" name="_csrf" value="%s"><label>Add new address</label><select name="gateway" id="gw" required><option value="">Select gateway</option>%s</select><div id="gf"></div><button class="btn w">Save address</button></form>%s</section>'
            '<section class="card"><h2>Withdraw</h2><p class="tiny">Pick one of your saved payment addresses and enter an amount. Funds leave your balance now and are sent after admin review.</p>'
            '<form method="post" action="/payments/withdraw"><input type="hidden" name="_csrf" value="%s"><label>Payment address</label><select name="address" required><option value="">Select an address</option>%s</select>'
            '<div class="row" style="justify-content:space-between"><label>Amount (multiples of %s)</label><a href="#" class="tiny ac" id="mx" style="font-weight:700">Use max (%s)</a></div><input name="amount" id="am" type="number" step="%s" min="%s" placeholder="0.00" required><button class="btn w">Withdraw now</button></form></section>'
            '<section class="card"><h2>History</h2><div class="tw"><table><tr><th>Date</th><th>Method</th><th>Details</th><th>Amount</th><th>TX ID</th><th>Status</th></tr>%s</table></div></section>') % (
        notices or '<span class="mut">No gateways available yet.</span>', money(u.get("balance", 0)), csrf(), "".join('<option value="%s">%s</option>' % (e(k), e(v.get("name"))) for k, v in gws.items()), arows or '<p class="mut">No saved addresses yet.</p>',
        csrf(), wopts, "$%s" % step, money(max(0, (int(float(u.get("balance", 0)) / step)) * step)), step, step, hrows or '<tr><td colspan="6" class="mut" style="text-align:center">No transaction history yet</td></tr>')
    view = {k: {"gw": a.get("gateway_name"), "v": a.get("values", {})} for k, a in addr.items() if isinstance(a, dict)}
    js = ("const G=%s,V=%s,BAL=%s,ST=%s;$('#gw').onchange=e=>{const g=G[e.target.value];$('#gf').innerHTML=g?g.fields.map(f=>'<label>'+esc(f.label)+(f.req?' *':'')+'</label>'+(f.type==='yesno'?'<select name=\"f_'+esc(f.key)+'\"'+(f.req?' required':'')+'><option value=\"\">Select</option><option>Yes</option><option>No</option></select>':'<input name=\"f_'+esc(f.key)+'\"'+(f.req?' required':'')+' placeholder=\"'+esc(f.label)+'\">')).join(''):''};"
          "function view(id){const a=V[id];modal('<h2>'+esc(a.gw)+'</h2>'+Object.entries(a.v).map(([k,v])=>'<label>'+esc(k)+'</label><div class=\"kb no-mask\">'+esc(v)+'</div>').join(''))}"
          "$('#mx').onclick=e=>{e.preventDefault();$('#am').value=(Math.floor(BAL/ST+1e-9)*ST).toFixed(2)};") % (
        jd({k: {"fields": v.get("fields", [])} for k, v in gws.items()}), jd(view), float(u.get("balance", 0)), step)
    return page("Payments", "payments", body, "Manage payout methods, withdrawals, and view your transaction history.", js)


@app.post("/payments/address/add")
@auth("payments")
def addr_add():
    gws = gateways()
    gid = request.form.get("gateway", "")
    gw = gws.get(gid)
    if not isinstance(gw, dict) or not flag(gw.get("enabled", 1)):
        session["flash"] = "Select a valid gateway."
        return redirect("/payments")
    vals = {}
    for f in gw.get("fields", []):
        v = request.form.get("f_" + f["key"], "").strip()[:200]
        if f.get("req") and not v:
            session["flash"] = "Fill in all required fields."
            return redirect("/payments")
        vals[f["label"]] = v
    first = next(iter(vals.values()), "")
    second = list(vals.values())[1] if len(vals) > 1 else first
    put("addresses/%s/%d" % (session["uid"], int(time.time() * 1000)), {"gateway": gid, "gateway_name": gw.get("name", gid), "label": (second[:6] + "..." + second[-4:]) if len(second) > 12 else second, "values": vals})
    session["flash"] = "Address saved."
    return redirect("/payments")


@app.post("/payments/address/delete")
@auth("payments")
def addr_del():
    k = safe(request.form.get("id", ""))
    if k:
        db("addresses/%s/%s" % (session["uid"], k), "DELETE")
    session["flash"] = "Address deleted."
    return redirect("/payments")


@app.post("/payments/withdraw")
@auth("payments")
def withdraw():
    uid, step = session["uid"], num("wd_step", 0.5)
    a = get("addresses/%s/%s" % (uid, safe(request.form.get("address", ""))))
    gw = gateways().get((a or {}).get("gateway")) if isinstance(a, dict) else None
    try:
        amt = round(float(request.form.get("amount", "0")), 6)
    except ValueError:
        amt = 0
    if not isinstance(gw, dict) or not flag(gw.get("enabled", 1)):
        session["flash"] = "Select a valid payment address."
    elif amt <= 0 or abs(amt / step - round(amt / step)) > 1e-6:
        session["flash"] = "Amount must be a multiple of %s." % money(step)
    elif amt < float(gw.get("min", 0)) or amt > float(gw.get("max", 1e9)):
        session["flash"] = "Amount must be between %s and %s." % (money(gw.get("min", 0)), money(gw.get("max", 0)))
    elif incr("users/%s/balance" % uid, -amt, floor=0) is None:
        session["flash"] = "Not enough balance."
    else:
        put("withdrawals/%s/%d" % (uid, int(time.time() * 1000)), {"gateway": a["gateway"], "gateway_name": a["gateway_name"], "label": a.get("label", ""), "values": a.get("values", {}),
                                                                   "amount": amt, "status": "pending", "txid": "", "created_at": int(time.time()), "username": user().get("username", uid)})
        session["flash"] = "Withdrawal requested. It will be reviewed by the administrator."
    return redirect("/payments")


# ---------------------------------------------------------------- API docs + gateway
@app.get("/api-docs")
@auth("api")
def api_docs():
    base = (PUBLIC or request.url_root.rstrip("/")) + "/api"
    eps = [("POST", "getnum", "Allocate one number from a range.", '{ "rid": "26134" }   // range digits (no XXX)',
            '{\n  "meta": { "code": 200, "status": "ok" },\n  "data": {\n    "full_number": "+447404333228",\n    "national_number": "7404333228",\n    "no_plus_number": "447404333228",\n    "country": "United Kingdom",\n    "operator": "EE"\n  },\n  "message": "number allocated",\n  "rid": "..."\n}',
            "Out of stock returns meta.code 2946."),
           ("GET", "liveaccess", "Recently active services and the ranges each one hit.", "",
            '{\n  "meta": { "code": 200, "status": "ok" },\n  "data": { "services": [ { "sid": "Telegram", "last_at": 1779460000000, "ranges": ["22501XXX"] } ] }\n}', "Cached for 60 seconds."),
           ("GET", "success-otp", "Your own last 50 successful OTPs.", "",
            '{\n  "meta": { "code": 200, "status": "ok" },\n  "data": { "otps": [ { "otp_id": "...", "number": "447404333228", "message": "Your code is 123456", "time": 1779460000000 } ] }\n}', "Only numbers allocated to you. Cached for 5 seconds."),
           ("GET", "console", "Global live feed of recent hits (last 15 minutes).", "",
            '{\n  "meta": { "code": 200, "status": "ok" },\n  "data": { "hits": [ { "range": "22501XXX", "sid": "WhatsApp", "message": "Your code 998877", "time": 1779460000000 } ] }\n}', "Phone numbers in messages are hidden. Cached for 5 seconds.")]
    cards = "".join('<section class="card"><div class="row"><span class="pill">%s</span><span class="kb f no-mask" style="padding:6px 10px">%s/%s</span><button class="btn sec sm" type="button" onclick="cp(\'%s/%s\')">Copy</button></div><p>%s</p>%s<label>Response</label><pre class="kb no-mask">%s</pre><p class="tiny">%s</p></section>' % (
        m, e(base), n, e(base), n, d, ('<label>Request body</label><pre class="kb no-mask">%s</pre>' % e(rq)) if rq else "", e(rs), e(note)) for m, n, d, rq, rs, note in eps)
    body = ('<section class="card"><div class="lab">Base path</div><div class="kb no-mask" style="margin:8px 0">%s</div><button class="btn sec sm" type="button" onclick="cp(\'%s\')">Copy</button></section>'
            '<section class="card"><h2>Playground</h2><p class="tiny">Paste your API key (generate it on your Profile page once an admin enables API access). It is sent in the mauthapi header.</p>'
            '<input id="pk" type="password" placeholder="mauthapi - your API key"><div class="row"><select id="pe" class="f"><option>POST getnum</option><option>GET liveaccess</option><option>GET success-otp</option><option>GET console</option></select><input id="pr" class="f" placeholder="rid (e.g. 26134)"><button class="btn" id="pgo" type="button">Run</button></div><pre class="kb no-mask" id="po" style="display:none"></pre></section>'
            '<section class="card"><h2>Public API</h2><p>Authenticate with the <code>mauthapi</code> header (or <code>Authorization: Bearer KEY</code>). Every response uses the envelope <code>{meta:{code,status}, data, message, rid}</code>.</p></section>%s') % (e(base), e(base), cards)
    js = ("$('#pgo').onclick=()=>{const [m,p]=$('#pe').value.split(' ');const o={method:m,headers:{mauthapi:$('#pk').value}};if(m==='POST'){o.body=JSON.stringify({rid:$('#pr').value});o.headers['Content-Type']='application/json'}"
          "fetch('/api/'+p,o).then(r=>r.json()).then(d=>{$('#po').style.display='block';$('#po').textContent=JSON.stringify(d,null,2)}).catch(()=>toast('Request failed'))};")
    return page("API Documentation", "api", body, "Your token API reference. Authenticate with the mauthapi header and try it live in the playground.", js)


def env(code, status, data=None, message="", http=None):
    r = jsonify(meta={"code": code, "status": status}, data=data, message=message, rid=secrets.token_hex(6))
    r.status_code = http or (code if 400 <= code < 600 else 200)
    return r


@app.get("/api")
def api_info():
    return env(200, "ok", {"base_url": (PUBLIC or request.url_root.rstrip("/")) + "/api", "auth_header": "mauthapi", "endpoints": ["POST /getnum", "GET /liveaccess", "GET /success-otp", "GET /console"]}, "ok")


@app.route("/api/<path:endpoint>", methods=["GET", "POST"])
def api_gateway(endpoint):
    if flag(S()["maintenance"]):
        return env(503, "maintenance", None, "Service is under maintenance")
    a = api_user()
    if not a:
        return env(401, "unauthorized", None, "Invalid, missing or disabled API key")
    uid, _u = a
    if not rate_ok(uid):
        return env(429, "rate_limited", None, "Too many requests, slow down")
    path = endpoint.strip("/")
    if path == "getnum" and request.method == "POST":
        rid = digits((request.get_json(silent=True) or {}).get("rid"))
        if not rid:
            return env(400, "bad_request", None, "rid is required")
        d, st = upstream("POST", "getnum", {"rid": rid})
        if record_number(uid, d):
            return jsonify(d), 200
        return jsonify(d if isinstance(d, dict) else {"meta": {"code": st}}), 200 if st < 400 else st
    if path == "getnum" or (path not in ("liveaccess", "console", "success-otp")) or request.method != "GET":
        return env(404, "not_found", None, "Endpoint not available")
    if path == "success-otp":
        lst = otps()
        if lst is None:
            return env(502, "error", None, "Provider unavailable")
        mine = {digits(v.get("number")) for v in (get("numbers/" + uid, {}, {"orderBy": '"$key"', "limitToLast": 200}) or {}).values() if isinstance(v, dict)}
        out = [{"otp_id": o.get("otp_id"), "number": o.get("number"), "message": o.get("message"), "time": o.get("time")} for o in lst if digits(o.get("number")) in mine]
        out.sort(key=lambda o: -tsec(o["time"]))
        return env(200, "ok", {"cached": False, "otps": out[:50]}, "ok")
    d, st = upstream("GET", path, ttl=60 if path == "liveaccess" else 5)
    if path == "console" and isinstance(d, dict) and isinstance(d.get("data"), dict):
        d = json.loads(json.dumps(d))
        for h in d["data"].get("hits", []):
            if isinstance(h, dict):
                h["message"] = maskn(h.get("message", ""))
    return jsonify(d), st


@app.errorhandler(Exception)
def errors(ex):
    from werkzeug.exceptions import HTTPException
    if isinstance(ex, HTTPException):
        return ex
    app.logger.exception("Unhandled error on %s %s", request.method, request.path)
    if request.path.startswith("/api/"):
        return env(500, "error", None, "Server error")
    return "Server error. The error was logged; check the Render logs.", 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT)
