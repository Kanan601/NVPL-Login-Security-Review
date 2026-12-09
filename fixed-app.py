import os
import time
import sqlite3
import secrets
from collections import defaultdict
from flask import Flask, request, render_template_string, redirect, session
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# DÜZƏLİŞ #04: Kriptoqrafik imzalı sessiya və təhlükəsiz cookie bayraqları
app.config.update(
    SECRET_KEY=os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32)),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

# Öz ayrıca bazasını yaradır ki, vulnerable-app bazasına toxunmasın
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixed_users.db")

# DÜZƏLİŞ #03: Brute-force əleyhinə Rate-Limiter (60 saniyədə maksimum 5 uğursuz cəhd)
FAILED_ATTEMPTS = defaultdict(list)
MAX_ATTEMPTS = 5
WINDOW_SECONDS = 60

# DÜZƏLİŞ #05 (əlavə): Timing fərqini azaltmaq üçün sabit yoxlama hash-i
DUMMY_HASH = generate_password_hash("dummy_constant_time_check")


def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            email TEXT NOT NULL,
            api_token TEXT NOT NULL
        )
    """)
    c.execute("SELECT COUNT(*) FROM users")
    if c.fetchone()[0] == 0:
        # DÜZƏLİŞ #02: Şifrələr açıq mətn deyil, PBKDF2-SHA256 + salt ilə hash-lənir
        users = [
            ("admin", generate_password_hash("Admin@NVPL2026!"), "superadmin", "admin@startup.local", "sk_live_9988776655aabbcc"),
            ("kenan.yusifov", generate_password_hash("SecOps#2026"), "analyst", "kenan@startup.local", "sk_live_1122334455ddeeff"),
        ]
        c.executemany(
            "INSERT INTO users (username, password_hash, role, email, api_token) VALUES (?, ?, ?, ?, ?)",
            users,
        )
    conn.commit()
    conn.close()


LOGIN_PAGE = """
<!DOCTYPE html>
<html lang="az">
<head>
    <meta charset="UTF-8">
    <title>NV Startap — Təhlükəsiz Giriş (Fixed)</title>
    <style>
        body { font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .box { background: #1e293b; padding: 32px; border-radius: 10px; box-shadow: 0 10px 25px rgba(0,0,0,0.4); width: 360px; border: 1px solid #334155; }
        h2 { margin-top: 0; text-align: center; color: #34d399; }
        input { width: 100%; padding: 11px; margin: 8px 0; box-sizing: border-box; background: #0f172a; border: 1px solid #475569; color: white; border-radius: 6px; }
        button { width: 100%; padding: 11px; background: #059669; color: white; border: none; border-radius: 6px; cursor: pointer; font-weight: 600; margin-top: 8px; }
        button:hover { background: #047857; }
        .alert { margin-top: 15px; padding: 10px; border-radius: 6px; font-size: 13px; background: #450a0a; color: #fca5a5; border: 1px solid #991b1b; }
    </style>
</head>
<body>
    <div class="box">
        <h2>Korporativ Portal (Təhlükəsiz)</h2>
        <form method="POST" action="/login">
            <input type="text" name="username" placeholder="İstifadəçi adı" required>
            <input type="password" name="password" placeholder="Şifrə" required>
            <button type="submit">Daxil ol</button>
        </form>
        {% if error %}
        <div class="alert">{{ error }}</div>
        {% endif %}
    </div>
</body>
</html>
"""

DASHBOARD_PAGE = """
<!DOCTYPE html>
<html lang="az">
<head>
    <meta charset="UTF-8">
    <title>İdarəetmə Paneli (Fixed)</title>
    <style>
        body { font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; padding: 40px; }
        .panel { max-width: 600px; margin: auto; background: #1e293b; padding: 28px; border-radius: 10px; border: 1px solid #334155; }
        h2 { color: #34d399; }
        .card { background: #0f172a; padding: 15px; border-radius: 6px; margin-top: 15px; font-family: monospace; }
        a { color: #38bdf8; text-decoration: none; display: inline-block; margin-top: 16px; }
    </style>
</head>
<body>
    <div class="panel">
        <h2>Sistemə Təhlükəsiz Giriş</h2>
        <div class="card">
            <p><strong>İstifadəçi:</strong> {{ username }}</p>
            <p><strong>Email:</strong> {{ email }}</p>
            <p><strong>Rol:</strong> {{ role }}</p>
            <p><strong>API Token:</strong> {{ api_token }}</p>
        </div>
        <a href="/logout">Çıxış et</a>
    </div>
</body>
</html>
"""


@app.route("/", methods=["GET"])
def index():
    return render_template_string(LOGIN_PAGE)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template_string(LOGIN_PAGE)

    client_ip = request.remote_addr or "127.0.0.1"
    now = time.time()

    FAILED_ATTEMPTS[client_ip] = [t for t in FAILED_ATTEMPTS[client_ip] if now - t < WINDOW_SECONDS]

    # DÜZƏLİŞ #03: 5 uğursuz cəhddən sonra HTTP 429 məhdudiyyəti
    if len(FAILED_ATTEMPTS[client_ip]) >= MAX_ATTEMPTS:
        return render_template_string(
            LOGIN_PAGE,
            error="Həddindən artıq uğursuz cəhd! 60 saniyə sonra yenidən cəhd edin."
        ), 429

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    # DÜZƏLİŞ #01: SQL Injection qarşısını almaq üçün Parameterized Query (?)
    c.execute(
        "SELECT id, username, password_hash, role, email, api_token FROM users WHERE username = ?",
        (username,),
    )
    user = c.fetchone()
    conn.close()

    # DÜZƏLİŞ #02 & #05: Hash yoxlanışı + bütün hallarda vahid ümumi xəta mesajı
    if not user:
        check_password_hash(DUMMY_HASH, password)
        FAILED_ATTEMPTS[client_ip].append(now)
        return render_template_string(
            LOGIN_PAGE,
            error="İstifadəçi adı və ya şifrə yanlışdır."
        ), 401

    if not check_password_hash(user[2], password):
        FAILED_ATTEMPTS[client_ip].append(now)
        return render_template_string(
            LOGIN_PAGE,
            error="İstifadəçi adı və ya şifrə yanlışdır."
        ), 401

    FAILED_ATTEMPTS.pop(client_ip, None)
    session.clear()
    session["user_id"] = user[0]
    session["username"] = user[1]
    session["role"] = user[3]
    session["email"] = user[4]
    session["api_token"] = user[5]
    return redirect("/dashboard")


@app.route("/dashboard", methods=["GET"])
def dashboard():
    if "user_id" not in session:
        return redirect("/")
    return render_template_string(
        DASHBOARD_PAGE,
        username=session["username"],
        email=session["email"],
        role=session["role"],
        api_token=session["api_token"],
    )


@app.route("/logout", methods=["GET"])
def logout():
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
