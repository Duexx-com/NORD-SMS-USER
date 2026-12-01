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

def get_setting(key: str, default=None):
    try:
        val = db.reference(f"settings/{key}").get()
        return val if val is not None else default
    except Exception:
        return default

def get_user_by_api_key(api_key: str):
    try:
        users = db.reference("users").order_by_child("api_key").equal_to(api_key).get()
        return list(users.values())[0] if users else None
    except Exception:
        return None

BASE_CSS = """
<style>
    body { font-family: 'Inter', sans-serif; background: #f3f4f6; margin: 0; display: flex; }
    .sidebar { width: 250px; background: #fff; height: 100vh; padding: 20px; border-right: 1px solid #e5e7eb; position: fixed; }
    .sidebar h2 { font-size: 20px; font-weight: 800; color: #111827; margin-bottom: 30px; display: flex; align-items: center; }
    .sidebar h2 span { color: #10b981; margin-right: 8px; }
    .nav-item { display: block; padding: 10px 15px; border-radius: 8px; color: #4b5563; text-decoration: none; margin-bottom: 5px; font-weight: 500; }
    .nav-item.active { background: #10b981; color: #fff; }
    .nav-item:hover { background: #f3f4f6; }
    .nav-item.active:hover { background: #10b981; }
    .main-content { margin-left: 250px; padding: 30px; width: calc(100% - 250px); }
    .card { background: #fff; border-radius: 12px; padding: 20px; border: 1px solid #e5e7eb; margin-bottom: 20px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 20px; }
    .stat-value { font-size: 24px; font-weight: 700; color: #111827; margin: 10px 0; }
    .stat-label { font-size: 13px; color: #6b7280; text-transform: uppercase; }
    .btn { background: #10b981; color: #fff; border: none; padding: 10px 20px; border-radius: 8px; cursor: pointer; text-decoration: none; display: inline-block; font-weight: 600; }
    .btn:hover { background: #059669; }
    .input { width: 100%; padding: 10px; border: 1px solid #d1d5db; border-radius: 8px; margin-bottom: 10px; box-sizing: border-box; }
    .error-box { background: #fee2e2; color: #991b1b; padding: 15px; border-radius: 8px; border: 1px solid #f87171; margin-bottom: 20px; font-family: monospace; }
    .success-box { background: #d1fae5; color: #065f46; padding: 15px; border-radius: 8px; border: 1px solid #34d399; margin-bottom: 20px; }
    table { width: 100%; border-collapse: collapse; }
    th, td { text-align: left; padding: 12px; border-bottom: 1px solid #e5e7eb; font-size: 14px; }
    th { color: #6b7280; font-weight: 600; }
    .badge { padding: 4px 8px; border-radius: 20px; font-size: 12px; font-weight: 600; }
    .badge-success { background: #d1fae5; color: #065f46; }
    .badge-warning { background: #fef3c7; color: #92400e; }
</style>
"""

def layout(content: str, active: str):
    nav = f"""
        <a href="/" class="nav-item {'active' if active=='dash' else ''}">Dashboard</a>
        <a href="/getnum" class="nav-item {'active' if active=='getnum' else ''}">Get Number</a>
        <a href="/withdraw" class="nav-item {'active' if active=='withdraw' else ''}">Withdraw</a>
        <a href="/logout" class="nav-item" style="color: #ef4444; margin-top: 20px;">Logout</a>
    """
    return f"""<!DOCTYPE html><html><head><title>User - NORD SMS</title><meta name="viewport" content="width=device-width, initial-scale=1">{BASE_CSS}</head>
    <body><div class="sidebar"><h2><span>N</span> NORD SMS.</h2>{nav}</div>
    <div class="main-content">{content}</div></body></html>"""

def get_user_from_session(request: Request):
    api_key = request.cookies.get("user_api_key")
    if not api_key: raise HTTPException(status_code=302, headers={"Location": "/login"})
    user = get_user_by_api_key(api_key)
    if not user: raise HTTPException(status_code=302, headers={"Location": "/login"})
    return user

# ================= ROUTES =================
@app.get("/health")
async def health_check():
    return {"status": "ok"}

@app.get("/login", response_class=HTMLResponse)
async def login_page():
    return f"<html><head>{BASE_CSS}</head><body style='display:flex;justify-content:center;align-items:center;height:100vh;'><div class='card' style='width:350px;'><h3>User Login</h3><form method='POST' action='/login'><input type='email' name='email' class='input' placeholder='Email' required><input type='password' name='password' class='input' placeholder='Password' required><button type='submit' class='btn' style='width:100%;'>Sign In</button></form></div></body></html>"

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
    
    content = f"""
    <h1>Welcome, {user.get('email')}</h1>
    <div class="grid">
        <div class="card"><div class="stat-label">Balance</div><div class="stat-value">${user.get('balance', 0.0):.4f}</div></div>
        <div class="card"><div class="stat-label">Your API Key</div><div class="stat-value" style="font-size:14px;font-family:monospace;">{user.get('api_key')}</div></div>
    </div>"""
    return layout(content, "dash")

@app.get("/getnum", response_class=HTMLResponse)
async def getnum(request: Request):
    try: user = get_user_from_session(request)
    except HTTPException: return RedirectResponse(url="/login")
    
    content = """
    <h1>Get Number</h1>
    <div class="card">
        <form method="POST" action="/getnum">
            <input type="text" name="rid" class="input" placeholder="Enter Range ID (e.g., 88017)" required>
            <button type="submit" class="btn">Get Number</button>
        </form>
    </div>"""
    return layout(content, "getnum")

@app.post("/getnum", response_class=HTMLResponse)
async def getnum_post(request: Request, rid: str = Form(...)):
    try: user = get_user_from_session(request)
    except HTTPException: return RedirectResponse(url="/login")
    
    master_url = get_setting("master_api_url")
    master_key = get_setting("master_api_key")
    
    if not master_url or not master_key:
        return layout("<h1>Error</h1><div class='error-box'>Admin has not configured the Master API yet.</div>", "getnum")
        
    async with httpx.AsyncClient() as client:
        try:
            res = await client.post(f"{master_url}/getnum", headers={"mauthapi": master_key}, json={"rid": rid}, timeout=10)
            data = res.json()
            if data.get("meta", {}).get("code") == 200:
                num = data["data"]["no_plus_number"]
                db.reference(f"owners/{num}").set({"email": user["email"], "time": time.time()})
                result = f"<div class='success-box'><h3>Success</h3><p>Number: <b>+{num}</b></p><p>Waiting for OTP...</p></div>"
            else:
                result = "<div class='error-box'><h3>Out of Stock</h3><p>No numbers available for this range.</p></div>"
        except Exception as e:
            result = f"<div class='error-box'><h3>Error</h3><p>{e}</p></div>"
            
    return layout(f"<h1>Get Number</h1>{result}", "getnum")

@app.get("/withdraw", response_class=HTMLResponse)
async def withdraw(request: Request):
    try: user = get_user_from_session(request)
    except HTTPException: return RedirectResponse(url="/login")
    
    # User history show
    try:
        wds = db.reference("withdrawals").get() or {}
        user_wds = {k: v for k, v in wds.items() if v.get("email") == user["email"]}
        rows = ""
        for wid, w in user_wds.items():
            st_class = "badge-warning" if w.get('status') == 'pending' else "badge-success"
            rows += f"<tr><td>{time.strftime('%Y-%m-%d %H:%M', time.gmtime(w.get('time', 0)))}</td><td>${w.get('amount', 0):.2f}</td><td><code>{w.get('wallet', '-')[:10]}...</code></td><td><span class='badge {st_class}'>{w.get('status', '-')}</span></td></tr>"
        history_table = f"<table><tr><th>Date</th><th>Amount</th><th>Wallet</th><th>Status</th></tr>{rows}</table>" if rows else "<p>No withdrawal history yet.</p>"
    except Exception:
        history_table = "<p>Could not load history.</p>"

    content = f"""
    <h1>Withdraw</h1>
    <div class="card">
        <p>Available Balance: <b style="font-size:20px;">${user.get('balance', 0.0):.4f}</b></p>
        <form method="POST" action="/withdraw">
            <label class="stat-label">Amount (Min $0.50)</label>
            <input type="number" step="0.01" min="0.50" name="amount" class="input" placeholder="Enter amount e.g. 0.50" required>
            <label class="stat-label">BSC (BEP20) Wallet Address</label>
            <input type="text" name="wallet" class="input" placeholder="0x..." required>
            <button type="submit" class="btn">Request Withdraw</button>
        </form>
    </div>
    <div class="card">
        <h3>Withdrawal History</h3>
        {history_table}
    </div>"""
    return layout(content, "withdraw")

@app.post("/withdraw", response_class=HTMLResponse)
async def withdraw_post(request: Request, amount: float = Form(...), wallet: str = Form(...)):
    try: user = get_user_from_session(request)
    except HTTPException: return RedirectResponse(url="/login")
    
    if amount < 0.5:
        return layout("<h1>Error</h1><div class='error-box'>Minimum withdraw is $0.50</div>", "withdraw")
    if amount > user.get("balance", 0.0):
        return layout("<h1>Error</h1><div class='error-box'>Insufficient balance.</div>", "withdraw")
    if not wallet.startswith("0x") or len(wallet) != 42:
        return layout("<h1>Error</h1><div class='error-box'>Invalid Wallet Address. Must start with 0x and be 42 characters long.</div>", "withdraw")
        
    try:
        wid = str(int(time.time()))
        db.reference(f"withdrawals/{wid}").set({"email": user["email"], "amount": amount, "wallet": wallet, "status": "pending", "time": time.time()})
        
        users = db.reference("users").order_by_child("email").equal_to(user["email"]).get()
        if users:
            uid = list(users.keys())[0]
            db.reference(f"users/{uid}/balance").set(round(user.get("balance", 0.0) - amount, 4))
            
        return layout("<h1>Success</h1><div class='success-box'>Withdrawal requested successfully. Wait for admin approval.</div>", "withdraw")
    except Exception as e:
        return layout(f"<h1>Error</h1><div class='error-box'>Failed: {str(e)}</div>", "withdraw")
