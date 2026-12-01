import os
import json
import time
import hashlib
import httpx
from fastapi import FastAPI, Request, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
import firebase_admin
from firebase_admin import credentials, db

# ================= CONFIGURATION =================
FIREBASE_JSON_STR = os.environ.get("FIREBASE_JSON")
FIREBASE_DB_URL = os.environ.get("FIREBASE_DB_URL")
MASTER_API_URL = os.environ.get("MASTER_API_URL", "")
MASTER_API_KEY = os.environ.get("MASTER_API_KEY", "")

try:
    if FIREBASE_JSON_STR and not firebase_admin._apps:
        cred_dict = json.loads(FIREBASE_JSON_STR)
        cred = credentials.Certificate(cred_dict)
        firebase_admin.initialize_app(cred, {'databaseURL': FIREBASE_DB_URL})
except Exception as e:
    print(f"🔥 FIREBASE INIT ERROR: {e}")

app = FastAPI()

# ================= UTILS =================
def hash_pw(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()

def get_user_by_api_key(api_key: str):
    try:
        users = db.reference("users").order_by_child("api_key").equal_to(api_key).get()
        return list(users.values())[0] if users else None
    except Exception:
        return None

BASE_CSS = """
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<style>
    * { box-sizing: border-box; }
    body { font-family: 'Inter', sans-serif; background: #f8fafc; margin: 0; display: flex; color: #1e293b; }
    .sidebar { width: 260px; background: #fff; height: 100vh; padding: 24px 16px; border-right: 1px solid #e2e8f0; position: fixed; display: flex; flex-direction: column; }
    .logo { display: flex; align-items: center; font-size: 22px; font-weight: 800; color: #0f172a; margin-bottom: 30px; padding-left: 10px; }
    .logo i { display: flex; justify-content: center; align-items: center; width: 32px; height: 32px; background: linear-gradient(135deg, #10b981, #3b82f6); color: white; border-radius: 8px; font-style: normal; margin-right: 10px; }
    .nav-section { font-size: 11px; font-weight: 700; color: #94a3b8; text-transform: uppercase; margin: 20px 0 8px 10px; letter-spacing: 0.5px; }
    .nav-item { display: flex; align-items: center; padding: 10px 14px; border-radius: 10px; color: #475569; text-decoration: none; margin-bottom: 4px; font-weight: 500; font-size: 14px; }
    .nav-item span { margin-right: 12px; font-size: 16px; }
    .nav-item.active { background: #10b981; color: #fff; box-shadow: 0 4px 10px rgba(16,185,129,0.2); }
    .nav-item:hover:not(.active) { background: #f1f5f9; color: #0f172a; }
    .main-content { margin-left: 260px; padding: 30px 40px; width: calc(100% - 260px); max-width: 1200px; }
    
    .top-bar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 30px; }
    .top-bar h1 { font-size: 24px; font-weight: 700; margin: 0; color: #0f172a; }
    .top-bar p { color: #64748b; margin: 4px 0 0 0; font-size: 14px; }
    
    .card { background: #fff; border-radius: 16px; padding: 24px; border: 1px solid #e2e8f0; margin-bottom: 24px; box-shadow: 0 1px 3px rgba(0,0,0,0.02); }
    .card-title { font-size: 16px; font-weight: 700; color: #0f172a; margin: 0 0 16px 0; display: flex; align-items: center; }
    .card-title span { margin-right: 8px; color: #10b981; }
    
    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 24px; }
    .grid-3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; }
    
    .stat-label { font-size: 12px; font-weight: 600; color: #64748b; text-transform: uppercase; letter-spacing: 0.5px; }
    .stat-value { font-size: 28px; font-weight: 800; color: #0f172a; margin: 8px 0 0 0; }
    
    .input-group { margin-bottom: 16px; }
    .input-group label { display: block; font-size: 13px; font-weight: 600; color: #475569; margin-bottom: 6px; }
    .input { width: 100%; padding: 12px 16px; border: 1px solid #cbd5e1; border-radius: 10px; font-size: 14px; outline: none; transition: 0.2s; }
    .input:focus { border-color: #10b981; box-shadow: 0 0 0 3px rgba(16,185,129,0.1); }
    
    .btn { background: #10b981; color: #fff; border: none; padding: 12px 24px; border-radius: 10px; cursor: pointer; font-weight: 600; font-size: 14px; display: inline-flex; justify-content: center; align-items: center; transition: 0.2s; }
    .btn:hover { background: #059669; }
    .btn-full { width: 100%; }
    
    .error-box { background: #fee2e2; color: #991b1b; padding: 16px; border-radius: 12px; border: 1px solid #f87171; margin-bottom: 20px; font-size: 14px; }
    .success-box { background: #ecfdf5; color: #065f46; padding: 16px; border-radius: 12px; border: 1px solid #34d399; margin-bottom: 20px; font-size: 14px; }
    
    table { width: 100%; border-collapse: collapse; }
    th, td { text-align: left; padding: 16px; border-bottom: 1px solid #e2e8f0; font-size: 14px; }
    th { color: #64748b; font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; }
    .badge { padding: 4px 10px; border-radius: 20px; font-size: 11px; font-weight: 700; text-transform: uppercase; }
    .badge-success { background: #dcfce7; color: #166534; }
    .badge-warning { background: #fef3c7; color: #92400e; }
    .badge-danger { background: #fee2e2; color: #991b1b; }
</style>
"""

def layout(content: str, active: str, user=None):
    balance = user.get('balance', 0.0) if user else 0.0
    nav = f"""
        <a href="/" class="nav-item {'active' if active=='dash' else ''}"><span>▦</span> Dashboard</a>
        <div class="nav-section">Dialer Panel</div>
        <a href="/getnum" class="nav-item {'active' if active=='getnum' else ''}"><span>#</span> Get Number</a>
        <a href="/console" class="nav-item {'active' if active=='console' else ''}"><span>_</span> Console</a>
        <a href="/summary" class="nav-item {'active' if active=='summary' else ''}"><span>📈</span> Summary</a>
        <div class="nav-section">Account</div>
        <a href="/profile" class="nav-item {'active' if active=='profile' else ''}"><span>👤</span> Profile</a>
        <a href="/withdraw" class="nav-item {'active' if active=='withdraw' else ''}"><span>💳</span> Payment</a>
        <a href="/logout" class="nav-item" style="color: #ef4444; margin-top: 20px;"><span>⎋</span> Logout</a>
    """
    return f"""<!DOCTYPE html>
    <html><head><title>NORD SMS - User Panel</title><meta name="viewport" content="width=device-width, initial-scale=1">
    {BASE_CSS}</head>
    <body>
        <div class="sidebar">
            <div class="logo"><i>N</i> NORD SMS.</div>
            {nav}
            <div style="margin-top: auto; padding-top: 20px;">
                <div style="background: #f8fafc; padding: 16px; border-radius: 12px; border: 1px solid #e2e8f0;">
                    <div class="stat-label">Available Balance</div>
                    <div style="font-size: 20px; font-weight: 800; color: #10b981;">${balance:.4f}</div>
                </div>
            </div>
        </div>
        <div class="main-content">
            {content}
        </div>
    </body></html>"""

def get_user_from_session(request: Request):
    api_key = request.cookies.get("user_api_key")
    if not api_key: raise HTTPException(status_code=302, headers={"Location": "/login"})
    user = get_user_by_api_key(api_key)
    if not user: raise HTTPException(status_code=302, headers={"Location": "/login"})
    return user

# ================= ROUTES =================
@app.get("/health")
async def health_check(): return {"status": "ok"}

@app.get("/login", response_class=HTMLResponse)
async def login_page():
    return f"""<html><head>{BASE_CSS}</head><body style='display:flex;justify-content:center;align-items:center;height:100vh;'>
    <div class='card' style='width:380px;'>
        <div class='logo' style='justify-content:center;margin-bottom:20px;'><i>N</i> NORD SMS.</div>
        <form method='POST' action='/login'>
            <div class='input-group'><label>Email Address</label><input type='email' name='email' class='input' placeholder='user@example.com' required></div>
            <div class='input-group'><label>Password</label><input type='password' name='password' class='input' placeholder='••••••••' required></div>
            <button type='submit' class='btn btn-full'>Sign In</button>
        </form>
    </div></body></html>"""

@app.post("/login")
async def login_post(email: str = Form(...), password: str = Form(...)):
    try:
        users = db.reference("users").order_by_child("email").equal_to(email).get()
        if users:
            user = list(users.values())[0]
            if user["password"] == hash_pw(password):
                res = RedirectResponse(url="/", status_code=302)
                res.set_cookie("user_api_key", user["api_key"])
                return res
    except Exception as e:
        print(f"Login error: {e}")
    return RedirectResponse(url="/login?error=1", status_code=302)

@app.get("/logout")
async def logout():
    res = RedirectResponse(url="/login", status_code=302)
    res.delete_cookie("user_api_key")
    return res

@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    try: user = get_user_from_session(request)
    except HTTPException: return RedirectResponse(url="/login")
    
    # Get recent OTP count
    try:
        owners = db.reference("owners").get() or {}
        my_nums = [k for k, v in owners.items() if v.get("email") == user["email"]]
        recent_otps = len(my_nums) # Simplified
    except: recent_otps = 0

    content = f"""
    <div class="top-bar">
        <div><h1>Welcome Back, {user.get('email').split('@')[0]}</h1><p>Here is your dashboard overview.</p></div>
    </div>
    <div class="grid-3">
        <div class="card">
            <div class="stat-label">Available Balance</div>
            <div class="stat-value" style="color:#10b981;">${user.get('balance', 0.0):.4f}</div>
        </div>
        <div class="card">
            <div class="stat-label">Active Numbers</div>
            <div class="stat-value">{len(my_nums) if 'my_nums' in locals() else 0}</div>
        </div>
        <div class="card">
            <div class="stat-label">Total OTPs</div>
            <div class="stat-value">{user.get('otps', 0)}</div>
        </div>
    </div>
    <div class="card">
        <h3 class="card-title"><span>📊</span> Quick Actions</h3>
        <p style="color:#64748b; font-size:14px;">Need a number to receive SMS? Head over to the Get Number page.</p>
        <a href="/getnum" class="btn">Get Number Now</a>
    </div>"""
    return layout(content, "dash", user)

@app.get("/getnum", response_class=HTMLResponse)
async def getnum(request: Request):
    try: user = get_user_from_session(request)
    except HTTPException: return RedirectResponse(url="/login")
    
    content = """
    <div class="top-bar"><div><h1>Get Number</h1><p>Allocate a number to receive OTP.</p></div></div>
    <div class="card" style="max-width:600px;">
        <form method="POST" action="/getnum">
            <div class="input-group">
                <label>Range ID / Service</label>
                <input type="text" name="rid" class="input" placeholder="e.g., 88017 or whatsapp" required>
            </div>
            <button type="submit" class="btn">Allocate Number</button>
        </form>
    </div>"""
    return layout(content, "getnum", user)

@app.post("/getnum", response_class=HTMLResponse)
async def getnum_post(request: Request, rid: str = Form(...)):
    try: user = get_user_from_session(request)
    except HTTPException: return RedirectResponse(url="/login")
    
    if not MASTER_API_URL or not MASTER_API_KEY:
        return layout("<div class='error-box'>Master API not configured by admin.</div>", "getnum", user)
        
    async with httpx.AsyncClient() as client:
        try:
            res = await client.post(f"{MASTER_API_URL}/getnum", headers={"mauthapi": MASTER_API_KEY}, json={"rid": rid}, timeout=15)
            data = res.json()
            if data.get("meta", {}).get("code") == 200:
                num = data["data"]["no_plus_number"]
                db.reference(f"owners/{num}").set({"email": user["email"], "time": time.time(), "rid": rid})
                result = f"<div class='success-box'><h3>Number Allocated!</h3><p>Phone: <b style='font-size:20px;'>+{num}</b></p><p>Please wait for OTP...</p></div>"
            else:
                result = "<div class='error-box'><h3>Out of Stock</h3><p>No numbers available for this range.</p></div>"
        except Exception as e:
            result = f"<div class='error-box'><h3>Error</h3><p>{e}</p></div>"
            
    content = f"""
    <div class="top-bar"><div><h1>Get Number</h1><p>Allocate a number to receive OTP.</p></div></div>
    <div class="card" style="max-width:600px;">
        <form method="POST" action="/getnum">
            <div class="input-group">
                <label>Range ID / Service</label>
                <input type="text" name="rid" class="input" placeholder="e.g., 88017" required>
            </div>
            <button type="submit" class="btn">Allocate Number</button>
        </form>
        <div style="margin-top:20px;">{result}</div>
    </div>"""
    return layout(content, "getnum", user)

@app.get("/withdraw", response_class=HTMLResponse)
async def withdraw(request: Request):
    try: user = get_user_from_session(request)
    except HTTPException: return RedirectResponse(url="/login")
    
    try:
        wds = db.reference("withdrawals").get() or {}
        user_wds = {k: v for k, v in wds.items() if v.get("email") == user["email"]}
        rows = ""
        for wid, w in user_wds.items():
            st_class = "badge-warning" if w.get('status') == 'pending' else "badge-success"
            rows += f"<tr><td>{time.strftime('%Y-%m-%d %H:%M', time.gmtime(w.get('time', 0)))}</td><td>${w.get('amount', 0):.2f}</td><td><code>{w.get('wallet', '-')}</code></td><td><span class='badge {st_class}'>{w.get('status', '-')}</span></td></tr>"
        history_table = f"<table><tr><th>Date</th><th>Amount</th><th>Wallet</th><th>Status</th></tr>{rows}</table>" if rows else "<p style='color:#64748b;'>No transaction history yet.</p>"
    except: history_table = "<p>Could not load history.</p>"

    content = f"""
    <div class="top-bar"><div><h1>Payment & Withdraw</h1><p>Manage your wallet and withdraw earnings.</p></div></div>
    <div class="grid-2">
        <div class="card">
            <h3 class="card-title"><span>💳</span> Withdraw Funds</h3>
            <p style="color:#64748b; font-size:14px; margin-bottom:20px;">Available: <b style="color:#0f172a;">${user.get('balance', 0.0):.4f}</b></p>
            <form method="POST" action="/withdraw">
                <div class="input-group">
                    <label>Amount (Min $0.50, Max $500)</label>
                    <input type="number" step="0.01" min="0.50" name="amount" class="input" placeholder="0.00" required>
                </div>
                <div class="input-group">
                    <label>BSC (BEP20) Wallet Address</label>
                    <input type="text" name="wallet" class="input" placeholder="0x..." required>
                </div>
                <button type="submit" class="btn btn-full">Withdraw Now</button>
            </form>
        </div>
        <div class="card">
            <h3 class="card-title"><span>📜</span> History</h3>
            {history_table}
        </div>
    </div>"""
    return layout(content, "withdraw", user)

@app.post("/withdraw", response_class=HTMLResponse)
async def withdraw_post(request: Request, amount: float = Form(...), wallet: str = Form(...)):
    try: user = get_user_from_session(request)
    except HTTPException: return RedirectResponse(url="/login")
    
    if amount < 0.5: return layout("<div class='error-box'>Minimum withdraw is $0.50</div>", "withdraw", user)
    if amount > user.get("balance", 0.0): return layout("<div class='error-box'>Insufficient balance.</div>", "withdraw", user)
    if not wallet.startswith("0x") or len(wallet) != 42: return layout("<div class='error-box'>Invalid Wallet Address.</div>", "withdraw", user)
        
    try:
        wid = str(int(time.time()))
        db.reference(f"withdrawals/{wid}").set({"email": user["email"], "amount": amount, "wallet": wallet, "status": "pending", "time": time.time()})
        users = db.reference("users").order_by_child("email").equal_to(user["email"]).get()
        if users:
            uid = list(users.keys())[0]
            db.reference(f"users/{uid}/balance").set(round(user.get("balance", 0.0) - amount, 4))
        return layout("<div class='success-box'>Withdrawal requested successfully. Wait for admin approval.</div>", "withdraw", user)
    except Exception as e:
        return layout(f"<div class='error-box'>Failed: {str(e)}</div>", "withdraw", user)

@app.get("/profile", response_class=HTMLResponse)
async def profile(request: Request):
    try: user = get_user_from_session(request)
    except HTTPException: return RedirectResponse(url="/login")
    
    content = f"""
    <div class="top-bar"><div><h1>Profile</h1><p>Manage personal information and API keys.</p></div></div>
    <div class="grid-2">
        <div class="card">
            <h3 class="card-title"><span>👤</span> Personal Information</h3>
            <div class="input-group"><label>Email Address</label><input type="text" class="input" value="{user.get('email')}" readonly style="background:#f8fafc;"></div>
            <div class="input-group"><label>Your API Key</label><input type="text" class="input" value="{user.get('api_key')}" readonly style="background:#f8fafc;font-family:monospace;"></div>
            <div class="input-group"><label>Account Status</label><input type="text" class="input" value="Active" readonly style="background:#f8fafc;color:#10b981;font-weight:bold;"></div>
        </div>
        <div class="card">
            <h3 class="card-title"><span>🔐</span> Security Status</h3>
            <div style="display:flex; justify-content:space-between; align-items:center; padding:16px 0; border-bottom:1px solid #e2e8f0;">
                <div><div style="font-weight:600;font-size:14px;">2 Step (Login)</div><div style="color:#64748b;font-size:12px;">Extra security for login</div></div>
                <div style="width:44px;height:24px;background:#e2e8f0;border-radius:12px;position:relative;"><div style="width:20px;height:20px;background:#fff;border-radius:50%;position:absolute;top:2px;left:2px;box-shadow:0 1px 3px rgba(0,0,0,0.1);"></div></div>
            </div>
            <div style="display:flex; justify-content:space-between; align-items:center; padding:16px 0;">
                <div><div style="font-weight:600;font-size:14px;">2 Step (Payment)</div><div style="color:#64748b;font-size:12px;">Verify before withdrawal</div></div>
                <div style="width:44px;height:24px;background:#e2e8f0;border-radius:12px;position:relative;"><div style="width:20px;height:20px;background:#fff;border-radius:50%;position:absolute;top:2px;left:2px;box-shadow:0 1px 3px rgba(0,0,0,0.1);"></div></div>
            </div>
        </div>
    </div>"""
    return layout(content, "profile", user)

@app.get("/console", response_class=HTMLResponse)
async def console(request: Request):
    try: user = get_user_from_session(request)
    except HTTPException: return RedirectResponse(url="/login")
    
    content = """
    <div class="top-bar"><div><h1>Live Console</h1><p>Global live feed of recent OTP hits.</p></div></div>
    <div class="card" style="text-align:center; padding:60px 20px;">
        <div style="font-size:40px; margin-bottom:20px;">📡</div>
        <h3 style="margin:0 0 10px 0;">Console Feed</h3>
        <p style="color:#64748b; font-size:14px;">Waiting for live OTPs from the master panel...</p>
    </div>"""
    return layout(content, "console", user)

@app.get("/summary", response_class=HTMLResponse)
async def summary(request: Request):
    try: user = get_user_from_session(request)
    except HTTPException: return RedirectResponse(url="/login")
    
    content = """
    <div class="top-bar"><div><h1>Summary</h1><p>Your performance metrics and earnings.</p></div></div>
    <div class="grid-3">
        <div class="card"><div class="stat-label">Total Allocation</div><div class="stat-value">0</div></div>
        <div class="card"><div class="stat-label">Success Rate</div><div class="stat-value" style="color:#10b981;">0%</div></div>
        <div class="card"><div class="stat-label">Total Earnings</div><div class="stat-value">$0.00</div></div>
    </div>
    <div class="card" style="text-align:center; padding:60px 20px;">
        <p style="color:#64748b; font-size:14px;">Detailed report will be available soon.</p>
    </div>"""
    return layout(content, "summary", user)
