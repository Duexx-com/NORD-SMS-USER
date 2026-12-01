# NORD SMS — User Panel + per-user API gateway (separate Render service)
import os, re, json, time, secrets, hashlib
from functools import wraps
from datetime import datetime, timezone
import requests
from flask import Flask, request, redirect, url_for, session, jsonify, render_template_string
from werkzeug.security import check_password_hash
from google.oauth2 import service_account
from google.auth.transport.requests import Request as GoogleRequest

app=Flask(__name__); app.secret_key=os.getenv("SESSION_SECRET","")
if not app.secret_key: raise RuntimeError("Set SESSION_SECRET.")
PORT=int(os.getenv("PORT","10000"))
DB_URL=os.getenv("FIREBASE_DB_URL","").rstrip("/"); DB_SECRET=os.getenv("FIREBASE_SECRET","")
DB_PATH=os.getenv("FIREBASE_PATH","nordsms").strip("/")
MASTER_API_BASE_URL=os.getenv("MASTER_API_BASE_URL","").rstrip("/")
MASTER_API_KEY=os.getenv("MASTER_API_KEY","")
PUBLIC_BASE_URL=os.getenv("PUBLIC_BASE_URL","").rstrip("/")
APP_NAME="NORD SMS"

def token():
    """Create a Firebase REST access token from the service-account secret."""
    if not DB_SECRET:
        raise RuntimeError("FIREBASE_SECRET is missing on the User Render service.")
    scopes=["https://www.googleapis.com/auth/firebase.database", "https://www.googleapis.com/auth/userinfo.email"]
    try:
        if DB_SECRET.lstrip().startswith("{"):
            info=json.loads(DB_SECRET)
            # Render environment variables sometimes contain escaped newlines.
            if info.get("private_key"):
                info["private_key"]=info["private_key"].replace("\\n", "\n")
            credentials=service_account.Credentials.from_service_account_info(info,scopes=scopes)
        else:
            credentials=service_account.Credentials.from_service_account_file(DB_SECRET,scopes=scopes)
        credentials.refresh(GoogleRequest())
        if not credentials.token:
            raise RuntimeError("Google authentication returned an empty access token.")
        return credentials.token
    except Exception as exc:
        app.logger.exception("Firebase service-account authentication failed")
        raise RuntimeError("Firebase authentication failed. Check FIREBASE_SECRET on both Render services.") from exc

def db(path="",method="GET",value=None):
    if not DB_URL:
        raise RuntimeError("FIREBASE_DB_URL is missing on the User Render service.")
    p="/".join(x for x in (DB_PATH,path.strip("/")) if x)
    url=f"{DB_URL}/{p}.json"
    try:
        response=requests.request(method,url,params={"access_token":token()},json=value,timeout=25)
        if not response.ok:
            # Keep credentials and response URLs out of logs and browser output.
            app.logger.error("Firebase REST request failed: method=%s path=%s status=%s body=%s",
                             method,p,response.status_code,response.text[:500])
        response.raise_for_status()
        return response.json() if response.content else None
    except requests.RequestException as exc:
        app.logger.exception("Firebase database request failed: method=%s path=%s",method,p)
        raise RuntimeError(f"Firebase database request failed ({type(exc).__name__}). Check FIREBASE_DB_URL, FIREBASE_SECRET and database rules.") from exc

def branding_logo():
    # Branding is optional; a branding read must never prevent login or page rendering.
    try:
        return get("settings/branding/logo_data_url", "") or ""
    except Exception:
        app.logger.exception("Could not load optional NORD SMS branding logo")
        return ""
def get(path,default=None):
    v=db(path); return default if v is None else v
def put(path,v): return db(path,"PUT",v)
def patch(path,v): return db(path,"PATCH",v)
def safe(s): return re.sub(r"[.$#\[\]/]","_",str(s))
def sha(s): return hashlib.sha256(s.encode()).hexdigest()
def csrf():
    if not session.get("_csrf"): session["_csrf"]=secrets.token_urlsafe(24)
    return session["_csrf"]
def user():
    uid=session.get("uid")
    return get("users/"+uid) if uid else None
def auth(fn):
    @wraps(fn)
    def inner(*a,**kw):
        u=user()
        if not u or u.get("status","active")!="active": session.clear(); return redirect("/login")
        if request.method=="POST":
            x=request.form.get("_csrf","")
            if not x or not secrets.compare_digest(x,session.get("_csrf","")): return "CSRF validation failed",400
        return fn(*a,**kw)
    return inner
def api_user():
    key=(request.headers.get("mauthapi") or request.headers.get("Authorization","").removeprefix("Bearer ")).strip()
    if not key: return None
    uid=get("api_keys/"+sha(key))
    if not uid: return None
    u=get("users/"+uid)
    return (uid,u) if u and u.get("status","active")=="active" and not u.get("api_key_locked", False) else None
def upstream(method,path,payload=None):
    allowed={"liveaccess","console","success-otp","getnum"}
    if path not in allowed: return {"error":"Endpoint not available"},404
    if not MASTER_API_BASE_URL or not MASTER_API_KEY: return {"error":"Provider is not configured on the server"},503
    try:
        r=requests.request(method,f"{MASTER_API_BASE_URL}/{path}",headers={"mauthapi":MASTER_API_KEY},json=payload,timeout=25)
        try: data=r.json()
        except ValueError: data={"message":r.text[:400]}
        return data,r.status_code
    except requests.RequestException as e: return {"error":type(e).__name__},502
def log_api(uid,path,status):
    ref=f"{int(time.time()*1000)}_{secrets.token_hex(3)}"
    patch("api_logs/"+safe(uid),{ref:{"endpoint":path,"status":status,"created_at":int(time.time())}})
def live_services():
    d,_=upstream("GET","liveaccess")
    return ((d.get("data") or {}).get("services") or []) if isinstance(d,dict) else []
def hits():
    d,_=upstream("GET","console")
    return ((d.get("data") or {}).get("hits") or []) if isinstance(d,dict) else []
def all_ranges():
    rows=[]
    for s in live_services():
        for r in (s.get("ranges") or []):
            digits=re.sub(r"\D","",str(r)); rows.append((str(s.get("sid","")),str(r),digits))
    return rows

# User-specific key authenticates here; master credentials remain server-side.
@app.get("/api")
def api_info():
    base=PUBLIC_BASE_URL or request.url_root.rstrip("/")
    return jsonify(base_url=base+"/api",auth_header="mauthapi",endpoints=["GET /liveaccess","GET /console","GET /success-otp","POST /getnum"])
@app.route("/api/<path:endpoint>",methods=["GET","POST"])
def api_gateway(endpoint):
    a=api_user()
    if not a: return jsonify(error="Invalid or missing personal API key"),401
    uid,u=a; path=endpoint.strip("/")
    data,status=upstream(request.method,path,request.get_json(silent=True) if request.method=="POST" else None)
    log_api(uid,path,status); return jsonify(data),status

CSS="""
<meta name=viewport content="width=device-width,initial-scale=1"><style>
*{box-sizing:border-box}body{margin:0;background:#f3f5f9;color:#182333;font:14px Arial}.side{position:fixed;width:225px;inset:0 auto 0 0;background:white;padding:20px 13px;border-right:1px solid #e8edf2;overflow:auto}.brand{font-size:21px;font-weight:900;margin:8px 10px 24px}.brand span{color:#24d6a2}.section{font-size:10px;color:#a1aaba;font-weight:bold;letter-spacing:1px;margin:18px 12px 6px}.nav{display:block;padding:11px 12px;border-radius:12px;color:#596579;text-decoration:none;font-weight:bold;margin:3px 0}.nav:hover,.active{background:#24d6a2;color:#063e30}.main{margin-left:225px;padding:25px;max-width:1550px}.top{display:flex;justify-content:space-between;align-items:center;margin-bottom:22px}h1{font-size:24px;margin:0 0 5px}h2{font-size:16px;margin:0 0 14px}.muted,.tiny{color:#8290a0}.tiny{font-size:11px}.card{background:white;border:1px solid #e7edf3;border-radius:17px;padding:18px;margin-bottom:15px;box-shadow:0 4px 18px #17233306}.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:13px}.label{font-size:10px;color:#8290a0;font-weight:bold;letter-spacing:.8px}.stat{font-size:25px;font-weight:850;margin-top:8px}.banner{background:#f8f7e9;border:1px solid #eeeacb;border-radius:16px;padding:18px;margin-bottom:15px}input,select{width:100%;padding:12px;border:1px solid #e0e7ef;border-radius:10px;margin:6px 0 12px}button,.btn{border:0;border-radius:10px;padding:11px 15px;background:#24d6a2;color:#063e30;font-weight:bold;cursor:pointer;text-decoration:none;display:inline-block}.secondary{background:#eef2f7;color:#455267}.danger{background:#fff0f0;color:#b43c3c}.row{display:flex;gap:8px;align-items:center}.row>*{flex:1}.pill{background:#e8fbf3;color:#15936c;border-radius:20px;padding:5px 9px;font-size:11px;font-weight:bold}.flash{background:#eafff5;color:#087b57;padding:12px;border-radius:10px;margin:10px 0}.tablewrap{overflow:auto}table{border-collapse:collapse;width:100%;min-width:580px}td,th{text-align:left;padding:12px;border-bottom:1px solid #edf0f4}th{font-size:10px;color:#8290a0;text-transform:uppercase}.keybox{font-family:monospace;word-break:break-all;background:#f5f7fa;padding:12px;border-radius:9px}
@media(max-width:800px){.side{width:65px;padding:13px 5px}.brand{font-size:0}.brand span{font-size:22px}.nav{font-size:0;text-align:center;padding:13px 4px}.nav:before{content:attr(data-icon);font-size:18px}.section{display:none}.main{margin-left:65px;padding:14px 10px}.grid{grid-template-columns:repeat(2,1fr)}}
</style>"""
NAV=[("Dashboard","/dashboard","▦","dashboard"),("Get Number","/get-number","#","getnum"),("Console","/console","›_","console"),("Summary","/summary","⌁","summary"),("Access List","/access-list","▤","access"),("Sender / Range","/ranges","#","range"),("Access Finder","/access-finder","⌕","accessfinder"),("Find Range","/find-range","⌕","finder"),("Access Findings","/findings","◎","findings"),("Profile","/profile","♙","profile"),("API Documentation","/api-docs","⌘","api"),("Payment History","/payment-history","▣","payments")]
def page(title,active,content):
    logo = branding_logo()
    mark = f'<img src="{logo}" alt="NORD SMS" style="max-width:42px;max-height:42px;object-fit:contain;vertical-align:middle;margin-right:8px;border-radius:8px">' if logo else '<span>N</span>'
    side=f'<aside class="side"><div class="brand">{mark} NORD SMS</div><div class="section">DIALER PANEL</div>'
    for label,href,icon,key in NAV[:8]: side+=f'<a class="nav {"active" if active==key else ""}" data-icon="{icon}" href="{href}">{icon} &nbsp; {label}</a>'
    side+='<div class="section">ACCOUNT</div>'
    for label,href,icon,key in NAV[8:]: side+=f'<a class="nav {"active" if active==key else ""}" data-icon="{icon}" href="{href}">{icon} &nbsp; {label}</a>'
    side+='<a class="nav" data-icon="↪" href="/logout">↪ &nbsp; Logout</a></aside>'
    u=user() or {}; return render_template_string(CSS+side+'<main class="main"><div class="top"><div><h1>'+title+'</h1><span class="muted">Welcome back, '+str(u.get("name") or u.get("username","User"))+'</span></div><span class="pill">● ACTIVE</span></div>'+content+'</main>')
@app.get("/health")
def health(): return jsonify(ok=True,service="nord-sms-user")
@app.route("/login",methods=["GET","POST"])
def login():
    err=""
    if request.method=="POST":
        name=request.form.get("username","").strip().lower()
        password=request.form.get("password","")
        if not name or not password:
            err='<div class=flash>Please enter both username and password.</div>'
        else:
            try:
                record=get("users/"+safe(name))
                stored_hash=(record or {}).get("password_hash", "") if isinstance(record,dict) else ""
                valid=False
                if record and isinstance(record,dict) and record.get("status","active")=="active" and stored_hash:
                    try:
                        valid=check_password_hash(stored_hash,password)
                    except (TypeError,ValueError):
                        app.logger.exception("Invalid password hash for user record %s",safe(name))
                if valid:
                    session.clear()
                    session["uid"]=safe(name)
                    csrf()
                    return redirect("/dashboard")
                err='<div class=flash>Invalid login or account disabled. Check the username and password, and confirm the account exists in the Admin Panel.</div>'
            except Exception as exc:
                app.logger.exception("User login failed while reading Firebase user record")
                # Do not expose Firebase URLs, service-account details or tokens to the browser.
                msg="Login service is temporarily unavailable. Check the User Panel Firebase settings in Render, then review the latest logs."
                if "FIREBASE_DB_URL" in str(exc) or "FIREBASE_SECRET" in str(exc):
                    msg="User Panel Firebase configuration is incomplete. Set FIREBASE_DB_URL and FIREBASE_SECRET in the User Render service."
                err=f'<div class=flash>{msg}</div>'
    logo = branding_logo()
    mark = f'<img src="{logo}" alt="NORD SMS" style="max-width:52px;max-height:52px;object-fit:contain">' if logo else '<span>N</span>'
    return render_template_string(CSS+f'<main class=card style="max-width:420px;margin:12vh auto"><div class=brand>{mark} NORD SMS</div><h2>User Login</h2>'+err+'<form method=post><input name=username placeholder=Username autocomplete=username required><input name=password type=password placeholder=Password autocomplete=current-password required><button style="width:100%">Sign in</button></form><p class=tiny>Accounts are created by the administrator. Public registration is disabled.</p></main>')
@app.get("/logout")
def logout(): session.clear();return redirect("/login")
@app.get("/")
def root(): return redirect("/dashboard")

@app.get("/dashboard")
@auth
def dashboard():
    u=user(); base=PUBLIC_BASE_URL or request.url_root.rstrip("/")
    h=hits(); content=f'<section class=banner><b>Welcome to {APP_NAME}!</b><p>Premium SMS access · Fast processing · Secure personal API.</p><span class=tiny>Official rate and payout rules are managed by the administrator.</span></section><section class=grid><div class=card><div class=label>YOUR BALANCE</div><div class=stat>${float(u.get("balance",0)):.4f}</div></div><div class=card><div class=label>LIVE CONSOLE HITS</div><div class=stat>{len(h)}</div></div><div class=card><div class=label>AVAILABLE SERVICES</div><div class=stat>{len(live_services())}</div></div><div class=card><div class=label>API STATUS</div><div class=stat style="font-size:18px">{"Connected" if MASTER_API_BASE_URL and MASTER_API_KEY else "Not configured"}</div></div></section><section class=card><h2>Quick access</h2><a class=btn href=/get-number>Get Number</a> <a class="btn secondary" href=/find-range>Find Range</a> <a class="btn secondary" href=/api-docs>API Docs</a></section>'
    return page("Dashboard","dashboard",content)

@app.route("/get-number",methods=["GET","POST"])
@auth
def get_number():
    services=live_services(); result=""
    if request.method=="POST":
        sid=request.form.get("service",""); rid=re.sub(r"\D","",request.form.get("range",""))
        data,status=upstream("POST","getnum",{"rid":rid})
        if status<400 and (data.get("meta") or {}).get("code")==200:
            result=f'<div class=flash>Number allocated: <b>{(data.get("data") or {}).get("no_plus_number","")}</b></div>'
        else: result=f'<div class=flash>{str(data.get("message") or data.get("error") or "No number available")[:180]}</div>'
    opts="".join(f'<option value="{s.get("sid","")}">{s.get("sid","")}</option>' for s in services)
    c=f'<section class=card><h2>Get Number</h2><form method=post><input type=hidden name=_csrf value="{csrf()}"><label>Sender ID / Service</label><select name=service required><option value="">Select service</option>{opts}</select><label>Number range / prefix</label><input name=range placeholder="e.g. 88017XXX" required><button>⚡ Get Number</button></form>{result}</section>'
    return page("Get Number","getnum",c)

@app.get("/console")
@auth
def console():
    rows=""
    for h in hits()[:100]:
        msg=re.sub(r"\+?\d{7,}","[hidden]",str(h.get("message","")))
        rows+=f'<tr><td>{h.get("sid","")}</td><td>{h.get("range","")}</td><td>{msg[:170]}</td><td>{h.get("time","")}</td></tr>'
    return page("Live Console","console",f'<section class=card><h2>Streaming OTP console</h2><a class="btn secondary" href=/console>Refresh</a><div class=tablewrap><table><tr><th>Sender ID</th><th>Range</th><th>Message (number masked)</th><th>Time</th></tr>{rows or "<tr><td colspan=4>No console data.</td></tr>"}</table></div></section>')

@app.get("/summary")
@auth
def summary():
    hs=hits(); counts={}
    for h in hs: counts[str(h.get("sid","Unknown"))]=counts.get(str(h.get("sid","Unknown")),0)+1
    rows="".join(f"<tr><td>{k}</td><td>{v}</td></tr>" for k,v in counts.items())
    return page("Summary Dashboard","summary",f'<section class=grid><div class=card><div class=label>CONSOLE HITS</div><div class=stat>{len(hs)}</div></div><div class=card><div class=label>SENDER IDS</div><div class=stat>{len(counts)}</div></div></section><section class=card><h2>Sender distribution</h2><table><tr><th>Sender ID</th><th>Hits</th></tr>{rows}</table></section>')

@app.get("/access-list")
@auth
def access_list():
    rows="".join(f"<tr><td>{sid}</td><td>{rng}</td><td>{digits}</td></tr>" for sid,rng,digits in all_ranges()[:500])
    return page("Access List","access",f'<section class=card><h2>Access List</h2><div class=tablewrap><table><tr><th>Sender ID</th><th>Range</th><th>Prefix</th></tr>{rows or "<tr><td colspan=3>No access data.</td></tr>"}</table></div></section>')

@app.get("/ranges")
@auth
def ranges():
    rows="".join(f"<tr><td>{sid}</td><td>{rng}</td><td>{digits}</td></tr>" for sid,rng,digits in all_ranges()[:1000])
    c=f'<section class=card><h2>Sender ID & Range</h2><p class=muted>Search by Sender ID or Range. Range prefixes end in XXX.</p><input id=q placeholder="Search Sender ID or Range..." oninput="filterRows()"><div class=tablewrap><table id=t><tr><th>Sender ID</th><th>Range</th><th>Prefix</th></tr>{rows}</table></div></section><script>function filterRows(){{let q=document.getElementById("q").value.toLowerCase();document.querySelectorAll("#t tr").forEach((r,i)=>{{if(i)r.style.display=r.innerText.toLowerCase().includes(q)?"":"none"}})}}</script>'
    return page("Sender ID & Range","range",c)

@app.get("/access-finder")
@auth
def access_finder():
    q=request.args.get("q","").lower().strip()
    found=[x for x in all_ranges() if q and any(q in v.lower() for v in x)]
    rows="".join(f"<tr><td>{a}</td><td>{b}</td><td>{c}</td></tr>" for a,b,c in found[:300])
    c=f'<section class=card><h2>Access Finder</h2><form><input name=q value="{q}" placeholder="Search Sender ID, country prefix or range..." required><button>Search Access</button></form><p class=tiny>{len(found)} matching access entries</p><div class=tablewrap><table><tr><th>Sender ID</th><th>Range</th><th>Prefix</th></tr>{rows or "<tr><td colspan=3>No matching access entries.</td></tr>"}</table></div></section>'
    return page("Access Finder","accessfinder",c)

@app.get("/find-range")
@auth
def find_range():
    q=request.args.get("q","").lower().strip(); found=[x for x in all_ranges() if q and any(q in v.lower() for v in x)]
    rows="".join(f"<tr><td>{a}</td><td>{b}</td><td>{c}</td></tr>" for a,b,c in found[:300])
    c=f'<section class=card><h2>Find Range</h2><form><input name=q value="{q}" placeholder="Sender ID, range or prefix..." required><button>Search</button></form><p class=tiny>{len(found)} matching ranges</p><div class=tablewrap><table><tr><th>Sender ID</th><th>Range</th><th>Prefix</th></tr>{rows or "<tr><td colspan=3>No matching ranges. Enter a search term.</td></tr>"}</table></div></section>'
    return page("Find Range","finder",c)

@app.get("/findings")
@auth
def findings():
    q=request.args.get("q","").lower().strip(); found=[h for h in hits() if q and (q in str(h.get("sid","")).lower() or q in str(h.get("range","")).lower())]
    rows=""
    for h in found[:200]:
        msg=re.sub(r"\+?\d{7,}","[hidden]",str(h.get("message","")))
        rows+=f'<tr><td>{h.get("sid","")}</td><td>{h.get("range","")}</td><td>{msg[:160]}</td></tr>'
    return page("Access Findings","findings",f'<section class=card><h2>Access Findings</h2><form><input name=q value="{q}" placeholder="Search sender ID or range..." required><button>Find</button></form><p class=tiny>{len(found)} matching findings</p><div class=tablewrap><table><tr><th>Sender ID</th><th>Range</th><th>Message</th></tr>{rows or "<tr><td colspan=3>No matching findings.</td></tr>"}</table></div></section>')

@app.route("/profile",methods=["GET","POST"])
@auth
def profile():
    uid=session["uid"]; u=user()
    if request.method=="POST":
        action=request.form.get("action")
        if action=="regen":
            if u.get("api_key_hash"): db("api_keys/"+u["api_key_hash"],"DELETE")
            key="vlt_"+secrets.token_urlsafe(32); u["api_key"]=key; u["api_key_hash"]=sha(key)
            u["api_key_locked"]=False
            put("users/"+uid,u); patch("api_keys",{sha(key):uid})
            return redirect("/profile")
        if action in ("lock_api", "unlock_api"):
            u["api_key_locked"] = (action=="lock_api")
            put("users/"+uid,u)
            return redirect("/profile")
        u["name"]=request.form.get("name","").strip(); put("users/"+uid,u); return redirect("/profile")
    base=(PUBLIC_BASE_URL or request.url_root.rstrip("/"))+"/api"; key=u.get("api_key","")
    safe_key=key.replace("&","&amp;").replace('"',"&quot;").replace("<","&lt;").replace(">","&gt;")
    c=f'<section class=card><h2>Profile</h2><form method=post><input type=hidden name=_csrf value="{csrf()}"><label>Username</label><input value="{u.get("username","")}" disabled><label>Email</label><input value="{u.get("email","")}" disabled><label>Display name</label><input name=name value="{u.get("name","")}"><button>Save</button></form></section><section class=card><h2>Your API Credentials</h2><label>Personal API Key</label><div class=row><input id=k type=password readonly value="{safe_key}" placeholder="No API key generated"><button type=button class=secondary onclick="toggleApiKey()">Unlock Key</button></div><label>Your API Base URL</label><div class=row><input id=b readonly value="{base}"></div><form method=post><input type=hidden name=_csrf value="{csrf()}"><input type=hidden name=action value={"unlock_api" if u.get("api_key_locked",False) else "lock_api"}><button class={"secondary" if u.get("api_key_locked",False) else "danger"}>{"Unlock API Access" if u.get("api_key_locked",False) else "Lock My API Key"}</button></form><form method=post><input type=hidden name=_csrf value="{csrf()}"><input type=hidden name=action value=regen><button class=danger>Regenerate API Key</button></form><p class=tiny>Tap Unlock Key to reveal your personal API key. Locking API access immediately disables API requests until unlocked. Keep your key private.</p><script>function toggleApiKey(){{let x=document.getElementById("k"),b=document.querySelector("button[onclick=\"toggleApiKey()\"]");if(x.type==="password"){{x.type="text";b.textContent="Lock Key"}}else{{x.type="password";b.textContent="Unlock Key"}}}}</script></section>'

    return page("Profile","profile",c)

@app.get("/api-docs")
@auth
def api_docs():
    base=(PUBLIC_BASE_URL or request.url_root.rstrip("/"))+"/api"
    c=f'<section class=card><h2>Authentication</h2><p>Send your personal API key in the <code>mauthapi</code> header.</p><div class=keybox>mauthapi: YOUR_PERSONAL_API_KEY</div></section><section class=card><h2>Your Base URL</h2><div class=keybox>{base}</div></section><section class=card><h2>Endpoints</h2><p>GET <code>{base}/liveaccess</code> — services and ranges</p><p>GET <code>{base}/console</code> — console messages</p><p>GET <code>{base}/success-otp</code> — successful OTP records</p><p>POST <code>{base}/getnum</code> — request a number, JSON body: <code>{{"rid":"88017"}}</code></p></section><section class=card><h2>Example</h2><div class=keybox>curl "{base}/liveaccess" -H "mauthapi: YOUR_PERSONAL_API_KEY"</div><p class=tiny>Requests are forwarded server-side using the private master API key.</p></section>'
    return page("API Documentation","api",c)

@app.get("/payment-history")
@auth
def payment_history():
    uid=session["uid"]; ps=get("payments",{}) or {}; items=[p for p in ps.values() if p.get("uid")==uid]
    rows=""
    for p in sorted(items,key=lambda x:x.get("created_at",0),reverse=True):
        dt=datetime.fromtimestamp(p.get("created_at",0),timezone.utc).strftime("%Y-%m-%d %H:%M") if p.get("created_at") else "—"
        rows+=f'<tr><td>{p.get("reference","")}</td><td>${float(p.get("amount",0)):.4f}</td><td>{p.get("type","")}</td><td>{p.get("status","")}</td><td>{dt}</td></tr>'
    return page("Payment History","payments",f'<section class=card><h2>Payment History</h2><div class=tablewrap><table><tr><th>Reference</th><th>Amount</th><th>Type</th><th>Status</th><th>Date UTC</th></tr>{rows or "<tr><td colspan=5>No payment history yet.</td></tr>"}</table></div></section>')

@app.errorhandler(Exception)
def errors(e):
    from werkzeug.exceptions import HTTPException
    if isinstance(e, HTTPException):
        return e
    app.logger.exception("Unhandled NORD SMS User Panel error on %s %s",request.method,request.path)
    return "Server error. The error was logged; check the latest User Panel Render logs.",500
if __name__=="__main__": app.run(host="0.0.0.0",port=PORT)
