import sqlite3
from flask import Flask, request, render_template_string, redirect, url_for, make_response

app = Flask(__name__)
DB_PATH = "startup_portal.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT,
            email TEXT,
            role TEXT,
            api_token TEXT
        )
    """)
    c.execute("INSERT OR IGNORE INTO users (username, password, email, role, api_token) VALUES ('admin', 'NvPl@Admin2026!', 'admin@startup.local', 'superadmin', 'sk_live_9988776655aabbcc')")
    c.execute("INSERT OR IGNORE INTO users (username, password, email, role, api_token) VALUES ('kenan.yusifov', 'SecOps#2026', 'kenan@startup.local', 'analyst', 'sk_live_1122334455ddeeff')")
    c.execute("INSERT OR IGNORE INTO users (username, password, email, role, api_token) VALUES ('finance_lead', 'FinPass!90', 'finance@startup.local', 'manager', 'sk_live_7766554433ffeedd')")
    conn.commit()
    conn.close()

LOGIN_PAGE = """
<!DOCTYPE html>
<html lang="az">
<head>
    <meta charset="UTF-8">
    <title>NV Startap — Korporativ Giriş</title>
    <style>
        body { font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .box { background: #1e293b; padding: 32px; border-radius: 10px; box-shadow: 0 10px 25px rgba(0,0,0,0.4); width: 350px; border: 1px solid #334155; }
        h2 { margin-top: 0; text-align: center; color: #38bdf8; }
        input { width: 100%; padding: 11px; margin: 8px 0; box-sizing: border-box; background: #0f172a; border: 1px solid #475569; color: white; border-radius: 6px; }
        button { width: 100%; padding: 11px; background: #0284c7; color: white; border: none; border-radius: 6px; cursor: pointer; font-weight: 600; margin-top: 8px; }
        button:hover { background: #0369a1; }
        .alert { margin-top: 15px; padding: 10px; border-radius: 6px; font-size: 13px; background: #450a0a; color: #fca5a5; border: 1px solid #991b1b; }
    </style>
</head>
<body>
    <div class="box">
        <h2>Korporativ Portal</h2>
        <form method="POST" action="/login">
            <input type="text" name="username" placeholder="İstifadəçi adı" required>
            <input type="password" name="password" placeholder="Şifrə" required>
            <button type="submit">Daxil ol</button>
        </form>
        {% if error %}<div class="alert">{{ error }}</div>{% endif %}
    </div>
</body>
</html>
"""

DASHBOARD_PAGE = """
<!DOCTYPE html>
<html lang="az">
<head>
    <meta charset="UTF-8">
    <title>İdarəetmə Paneli</title>
    <style>
        body { font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; padding: 40px; }
        .panel { max-width: 650px; margin: auto; background: #1e293b; padding: 25px; border-radius: 10px; border: 1px solid #334155; }
        h2 { color: #4ade80; }
        .info { background: #0f172a; padding: 15px; border-radius: 6px; margin: 15px 0; font-family: monospace; }
        a { color: #38bdf8; text-decoration: none; }
    </style>
</head>
<body>
    <div class="panel">
        <h2>Sistemə Uğurlu Giriş</h2>
        <div class="info">
            <p><strong>İstifadəçi:</strong> {{ user[1] }}</p>
            <p><strong>Email:</strong> {{ user[2] }}</p>
            <p><strong>Rol:</strong> {{ user[3] }}</p>
            <p><strong>API Token:</strong> {{ user[4] }}</p>
        </div>
        <a href="/logout">Çıxış et</a>
    </div>
</body>
</html>
"""

@app.route("/", methods=["GET"])
def index():
    return render_template_string(LOGIN_PAGE)

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    # REAL SQL INJECTION: Həm username, həm password birbaşa SQL sorğusuna birləşir
    query = f"SELECT id, username, email, role, api_token FROM users WHERE username = '{username}' AND password = '{password}'"
    try:
        c.execute(query)
        user = c.fetchone()
    except sqlite3.Error as e:
        conn.close()
        return render_template_string(LOGIN_PAGE, error=f"Database Error: {str(e)}"), 500

    if user:
        conn.close()
        resp = make_response(redirect(url_for("dashboard")))
        # ZƏİF SESSION COOKIE: HttpOnly, Secure və SameSite yoxdur + proqnozlaşdırılan dəyər
        resp.set_cookie("session_user", f"{user[0]}:{user[1]}:{user[3]}")
        return resp

    # USERNAME ENUMERATION: İstifadəçinin mövcud olub-olmadığını fərqli cavabla bildirir
    c.execute(f"SELECT id FROM users WHERE username = '{username}'")
    exists = c.fetchone()
    conn.close()

    if exists:
        return render_template_string(LOGIN_PAGE, error="Daxil edilən şifrə yanlışdır!"), 401
    return render_template_string(LOGIN_PAGE, error="Bu adda istifadəçi mövcud deyil!"), 401

@app.route("/dashboard", methods=["GET"])
def dashboard():
    cookie = request.cookies.get("session_user")
    if not cookie:
        return redirect(url_for("index"))
    user_id = cookie.split(":")[0]
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute(f"SELECT id, username, email, role, api_token FROM users WHERE id = {user_id}")
    user = c.fetchone()
    conn.close()
    if not user:
        return redirect(url_for("index"))
    return render_template_string(DASHBOARD_PAGE, user=user)

@app.route("/logout")
def logout():
    resp = make_response(redirect(url_for("index")))
    resp.delete_cookie("session_user")
    return resp

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=False)