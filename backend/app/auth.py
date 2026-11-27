"""Eigenständiges Login- & Account-System für PicoKasse (PBKDF2-HMAC-SHA256, 30-Tage-Cookie, Admin-Steuerung)."""
from __future__ import annotations

import datetime
import hashlib
import hmac
import html as html_lib
import json
import os
import re
import secrets
import time
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field

from . import database as db

AUTH_ENABLED = os.environ.get("AUTH_ENABLED", "true").strip().lower() not in ("0", "false", "no", "off")
COOKIE_NAME = "picokasse_session"
COOKIE_MAX_AGE = 30 * 24 * 3600  # 30 Tage
PBKDF2_ITERATIONS = 200_000

USERS_FILE = db.DATA_DIR / "users.json"
SECRET_FILE = db.DATA_DIR / "auth_secret.key"

# Brute-Force-Schutz: {ip: [timestamps]}
_failed_attempts: dict[str, list[float]] = {}
MAX_ATTEMPTS = 5
WINDOW_SEC = 900  # 15 Minuten

USERNAME_RE = re.compile(r"^[a-z0-9_.-]{2,32}$")


def _get_secret() -> str:
    env_sec = os.environ.get("AUTH_SECRET", "").strip()
    if env_sec:
        return env_sec
    db.DATA_DIR.mkdir(parents=True, exist_ok=True)
    if SECRET_FILE.exists():
        val = SECRET_FILE.read_text(encoding="utf-8").strip()
        if val:
            return val
    val = secrets.token_hex(32)
    SECRET_FILE.write_text(val, encoding="utf-8")
    try:
        os.chmod(SECRET_FILE, 0o600)
    except OSError:
        pass
    return val


def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    if not salt_hex:
        salt_hex = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), PBKDF2_ITERATIONS)
    return salt_hex, dk.hex()


def verify_password(password: str, salt_hex: str, expected_hash_hex: str) -> bool:
    try:
        _, calc_hex = hash_password(password, salt_hex)
        return hmac.compare_digest(calc_hex, expected_hash_hex)
    except Exception:
        return False


def save_users(users: dict[str, dict]) -> None:
    db.DATA_DIR.mkdir(parents=True, exist_ok=True)
    tmp_path = USERS_FILE.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(users, indent=2, ensure_ascii=False), encoding="utf-8")
    try:
        os.chmod(tmp_path, 0o600)
    except OSError:
        pass
    os.replace(tmp_path, USERS_FILE)


def load_users() -> dict[str, dict]:
    if USERS_FILE.exists():
        try:
            data = json.loads(USERS_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data:
                if "berny" in data and data["berny"].get("role") != "admin":
                    data["berny"]["role"] = "admin"
                    save_users(data)
                return data
        except Exception:
            pass

    admin_user = os.environ.get("ADMIN_USER", "berny").strip().lower() or "berny"
    initial_pw = os.environ.get("ADMIN_INITIAL_PASSWORD", "").strip() or secrets.token_urlsafe(12)
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    salt, pw_hash = hash_password(initial_pw)
    users = {
        admin_user: {
            "username": admin_user,
            "role": "admin",
            "salt": salt,
            "pw_hash": pw_hash,
            "created_at": now_str,
        }
    }
    save_users(users)
    return users


def init_auth() -> None:
    _get_secret()
    load_users()


def create_token(username: str) -> str:
    uname = username.strip().lower()
    exp = int(time.time()) + COOKIE_MAX_AGE
    payload = f"{uname}:{exp}"
    sig = hmac.new(_get_secret().encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def verify_token(token: str | None) -> dict | None:
    if not token or token.count(":") != 2:
        return None
    user, exp_str, sig = token.split(":")
    if not exp_str.isdigit() or int(exp_str) < int(time.time()):
        return None
    payload = f"{user}:{exp_str}"
    expected = hmac.new(_get_secret().encode(), payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    users = load_users()
    u = users.get(user.lower())
    if not u:
        return None
    return {"username": user.lower(), "role": u.get("role", "user")}


def get_current_user(request: Request) -> dict | None:
    if not AUTH_ENABLED:
        return {"username": "berny", "role": "admin"}
    return verify_token(request.cookies.get(COOKIE_NAME))


def _client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _is_rate_limited(ip: str) -> bool:
    now = time.time()
    attempts = [t for t in _failed_attempts.get(ip, []) if now - t < WINDOW_SEC]
    _failed_attempts[ip] = attempts
    return len(attempts) >= MAX_ATTEMPTS


def _record_failure(ip: str) -> None:
    _failed_attempts.setdefault(ip, []).append(time.time())


def _is_secure_request(request: Request) -> bool:
    env_sec = os.environ.get("COOKIE_SECURE", "auto").strip().lower()
    if env_sec in ("1", "true", "yes"):
        return True
    if env_sec in ("0", "false", "no"):
        return False
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "").lower()
    return proto == "https"


# --------------------------------------------------------------------------- Pydantic Modelle
class LoginIn(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)
    remember: bool = True


class PasswordChangeIn(BaseModel):
    currentPassword: str = Field(..., min_length=1, max_length=256)
    newPassword: str = Field(..., min_length=8, max_length=256)


class CreateUserIn(BaseModel):
    username: str = Field(..., min_length=2, max_length=32)
    password: str = Field(..., min_length=8, max_length=256)
    role: Literal["admin", "user"] = "user"


class ResetPasswordIn(BaseModel):
    newPassword: str = Field(..., min_length=8, max_length=256)


class ChangeRoleIn(BaseModel):
    role: Literal["admin", "user"]


router = APIRouter()


@router.get("/login", response_class=HTMLResponse, include_in_schema=False)
def login_page(request: Request):
    if not AUTH_ENABLED or get_current_user(request):
        return RedirectResponse(url="/", status_code=302)
    html = """<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="PicoKasse">
<title>PicoKasse Login</title>
<style>
  :root { --bg: #0f172a; --card: #1e293b; --accent: #059669; --accent2: #10b981; --text: #f8fafc; --muted: #94a3b8; }
  * { box-sizing: border-box; margin: 0; padding: 0; font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; -webkit-tap-highlight-color: transparent; }
  html, body { touch-action: manipulation; -webkit-text-size-adjust: 100%; }
  body { background: radial-gradient(circle at top, #064e3b 0%, var(--bg) 70%); color: var(--text); min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 1.5rem; }
  .box { background: rgba(30, 41, 59, 0.94); border: 1px solid rgba(255,255,255,0.1); border-radius: 1.25rem; padding: 2.25rem 2rem; width: 100%; max-width: 430px; box-shadow: 0 25px 50px -12px rgba(0,0,0,0.6); }
  .logo { font-size: 2.6rem; text-align: center; margin-bottom: 0.45rem; }
  h1 { font-size: 1.45rem; text-align: center; margin-bottom: 0.3rem; }
  p.sub { color: var(--muted); font-size: 0.9rem; text-align: center; margin-bottom: 1.6rem; }
  label { display: block; font-size: 0.9rem; color: var(--muted); margin-bottom: 0.4rem; margin-top: 1rem; }
  input[type="text"], input[type="password"] { width: 100%; min-height: 48px; padding: 0.8rem 1rem; border-radius: 0.75rem; border: 1px solid rgba(255,255,255,0.16); background: #0f172a; color: #fff; font-size: 16px; outline: none; }
  input:focus { border-color: var(--accent2); box-shadow: 0 0 0 3px rgba(16,185,129,0.22); }
  .rem { display: flex; align-items: center; gap: 0.65rem; margin-top: 1.15rem; font-size: 0.92rem; color: var(--muted); min-height: 44px; }
  .rem input { width: 22px; height: 22px; accent-color: var(--accent2); cursor: pointer; flex-shrink: 0; }
  button { width: 100%; min-height: 50px; margin-top: 1.4rem; padding: 0.9rem; border: none; border-radius: 0.75rem; background: linear-gradient(135deg, var(--accent), var(--accent2)); color: #fff; font-weight: 600; font-size: 1rem; cursor: pointer; transition: opacity 0.15s, transform 0.1s; }
  button:hover { opacity: 0.93; }
  button:active { transform: scale(0.98); }
  .err { display: none; background: rgba(239, 68, 68, 0.16); border: 1px solid rgba(239, 68, 68, 0.45); color: #fca5a5; padding: 0.8rem 1rem; border-radius: 0.7rem; font-size: 0.9rem; margin-bottom: 1rem; text-align: center; }
</style>
</head>
<body>
  <div class="box">
    <div class="logo">🧾🔐</div>
    <h1>PicoKasse Login</h1>
    <p class="sub">Kassenbuch, Kassenbericht &amp; Quittungen</p>
    <div id="err" class="err"></div>
    <form id="login-form">
      <label for="username">Benutzername</label>
      <input type="text" id="username" required autocomplete="username" autocapitalize="none" autofocus>
      <label for="password">Passwort</label>
      <input type="password" id="password" required autocomplete="current-password">
      <div class="rem">
        <input type="checkbox" id="remember" checked>
        <label for="remember" style="margin:0;cursor:pointer;">30 Tage auf diesem Gerät angemeldet bleiben</label>
      </div>
      <button type="submit" id="submit-btn">Anmelden</button>
    </form>
  </div>
  <script>
    document.getElementById('login-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const err = document.getElementById('err');
      const btn = document.getElementById('submit-btn');
      err.style.display = 'none';
      btn.disabled = true;
      btn.textContent = 'Prüfe Zugangsdaten...';
      try {
        const res = await fetch('/api/auth/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            username: document.getElementById('username').value.trim(),
            password: document.getElementById('password').value,
            remember: document.getElementById('remember').checked
          })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          err.textContent = data.detail || 'Anmeldung fehlgeschlagen.';
          err.style.display = 'block';
          btn.disabled = false;
          btn.textContent = 'Anmelden';
          return;
        }
        window.location.href = '/';
      } catch (ex) {
        err.textContent = 'Verbindungsfehler zum Server.';
        err.style.display = 'block';
        btn.disabled = false;
        btn.textContent = 'Anmelden';
      }
    });
  </script>
</body>
</html>"""
    return HTMLResponse(html, headers={"Cache-Control": "no-store"})


@router.get("/account", response_class=HTMLResponse, include_in_schema=False)
def account_page(request: Request):
    user = get_current_user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    safe_user = html_lib.escape(user["username"])
    is_adm = user["role"] == "admin"
    role_badge = '<span class="role-badge admin">👑 Admin</span>' if is_adm else '<span class="role-badge">👤 User</span>'
    admin_block = """
    <div class="panel">
      <h2>👑 Admin-Bereich: Neuen Account anlegen</h2>
      <p class="sub">Lege weitere Accounts (z. B. für Mitarbeiter oder iPad-Nutzer) an.</p>
      <form id="create-form" class="grid-form">
        <div>
          <label>Benutzername (Kleinbuchstaben/Zahlen)</label>
          <input type="text" id="new-user" placeholder="z. B. pico" autocapitalize="none" required>
        </div>
        <div>
          <label>Initiales Passwort (min. 8 Zeichen)</label>
          <input type="password" id="new-user-pw" placeholder="Mindestens 8 Zeichen" minlength="8" required>
        </div>
        <div>
          <label>Rolle</label>
          <select id="new-user-role">
            <option value="user">👤 Standard-User</option>
            <option value="admin">👑 Administrator</option>
          </select>
        </div>
        <div style="display:flex;align-items:flex-end;">
          <button type="submit" class="btn-primary">+ Account anlegen</button>
        </div>
      </form>
    </div>

    <div class="panel">
      <h2>👥 Alle PicoKasse-Accounts</h2>
      <p class="sub">Passwörter zurücksetzen, Rollen umschalten oder Accounts entfernen.</p>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Account</th>
              <th>Rolle</th>
              <th>Angelegt</th>
              <th>Passwort direkt ändern</th>
              <th style="text-align:right;">Aktionen</th>
            </tr>
          </thead>
          <tbody id="users-tbody"></tbody>
        </table>
      </div>
    </div>
    """ if is_adm else ""

    html = f"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
<meta name="apple-mobile-web-app-capable" content="yes">
<title>PicoKasse Account-Steuerung</title>
<style>
  :root {{ --bg: #0f172a; --card: rgba(30, 41, 59, 0.92); --accent: #059669; --accent2: #10b981; --text: #f8fafc; --muted: #94a3b8; }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; -webkit-tap-highlight-color: transparent; }}
  html, body {{ touch-action: manipulation; -webkit-text-size-adjust: 100%; }}
  body {{ background: radial-gradient(circle at top, #064e3b 0%, var(--bg) 75%); color: var(--text); min-height: 100vh; padding: 1.75rem 1.25rem 4rem; }}
  .container {{ max-width: 1040px; margin: 0 auto; }}
  header {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 1rem; margin-bottom: 2rem; padding-bottom: 1.25rem; border-bottom: 1px solid rgba(255,255,255,0.1); }}
  .brand {{ display: flex; align-items: center; gap: 0.9rem; }}
  .brand-icon {{ font-size: 2rem; }}
  .brand h1 {{ font-size: 1.4rem; font-weight: 700; }}
  .brand p {{ color: var(--muted); font-size: 0.9rem; }}
  .nav-bar {{ display: flex; flex-wrap: wrap; align-items: center; gap: 0.75rem; }}
  .btn-nav {{ display: inline-flex; align-items: center; justify-content: center; min-height: 46px; color: #fff; text-decoration: none; padding: 0.6rem 1.1rem; border-radius: 0.75rem; background: rgba(255,255,255,0.08); border: 1px solid rgba(255,255,255,0.15); font-weight: 500; }}
  .btn-nav:active {{ transform: scale(0.97); }}
  .panel {{ background: var(--card); border: 1px solid rgba(255,255,255,0.1); border-radius: 1.1rem; padding: 1.6rem; margin-bottom: 1.5rem; }}
  .panel h2 {{ font-size: 1.18rem; margin-bottom: 0.35rem; }}
  .panel p.sub {{ color: var(--muted); font-size: 0.9rem; margin-bottom: 1.25rem; }}
  .grid-form {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 1rem; }}
  label {{ display: block; font-size: 0.85rem; color: var(--muted); margin-bottom: 0.4rem; }}
  input[type="text"], input[type="password"], select {{ width: 100%; min-height: 46px; padding: 0.75rem 0.95rem; border-radius: 0.65rem; border: 1px solid rgba(255,255,255,0.16); background: #0f172a; color: #fff; font-size: 16px; outline: none; }}
  input:focus, select:focus {{ border-color: var(--accent2); }}
  .btn-primary {{ width: 100%; min-height: 46px; padding: 0.8rem 1.1rem; border: none; border-radius: 0.65rem; background: linear-gradient(135deg, var(--accent), var(--accent2)); color: #fff; font-weight: 600; font-size: 0.98rem; cursor: pointer; }}
  .btn-primary:active {{ transform: scale(0.98); }}
  .role-badge {{ font-size: 0.8rem; font-weight: 600; padding: 0.25rem 0.7rem; border-radius: 999px; background: rgba(148,163,184,0.15); color: #cbd5e1; border: 1px solid rgba(148,163,184,0.3); }}
  .role-badge.admin {{ background: rgba(16,185,129,0.18); color: #6ee7b7; border-color: rgba(16,185,129,0.4); }}
  .alert {{ display: none; padding: 0.9rem 1.1rem; border-radius: 0.75rem; margin-bottom: 1.25rem; font-size: 0.92rem; }}
  .alert.ok {{ background: rgba(16, 185, 129, 0.16); border: 1px solid rgba(16, 185, 129, 0.45); color: #6ee7b7; }}
  .alert.err {{ background: rgba(239, 68, 68, 0.16); border: 1px solid rgba(239, 68, 68, 0.45); color: #fca5a5; }}
  .table-wrap {{ overflow-x: auto; -webkit-overflow-scrolling: touch; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.95rem; }}
  th, td {{ padding: 0.9rem 0.75rem; text-align: left; border-bottom: 1px solid rgba(255,255,255,0.08); }}
  th {{ color: var(--muted); font-size: 0.82rem; text-transform: uppercase; }}
  .inline-pw {{ display: flex; flex-wrap: wrap; gap: 0.5rem; align-items: center; }}
  .inline-pw input {{ max-width: 210px; min-height: 42px; padding: 0.5rem 0.75rem; font-size: 16px; }}
  .btn-sm {{ min-height: 42px; padding: 0.55rem 0.9rem; border-radius: 0.6rem; border: 1px solid rgba(255,255,255,0.18); background: rgba(255,255,255,0.08); color: #fff; font-size: 0.88rem; cursor: pointer; }}
  .btn-sm.secondary {{ color: #6ee7b7; border-color: rgba(16,185,129,0.35); margin-right: 0.35rem; }}
  .btn-sm.danger {{ color: #fca5a5; border-color: rgba(239,68,68,0.35); background: rgba(239,68,68,0.1); }}
</style>
</head>
<body>
  <div class="container">
    <header>
      <div class="brand">
        <span class="brand-icon">🧾🔐</span>
        <div>
          <h1>PicoKasse Account-Steuerung</h1>
          <p>Angemeldet als <strong>{safe_user}</strong> {role_badge}</p>
        </div>
      </div>
      <div class="nav-bar">
        <a class="btn-nav" href="/">← Zurück zur Kasse</a>
        <a class="btn-nav" href="/logout" style="color:#fca5a5;border-color:rgba(239,68,68,0.3);">Abmelden</a>
      </div>
    </header>

    <div id="msg-box" class="alert"></div>

    <div class="panel">
      <h2>🔑 Eigenes Passwort ändern ({safe_user})</h2>
      <p class="sub">Passwörter werden mit PBKDF2-HMAC-SHA256 (200.000 Iterationen + Zufalls-Salt) gespeichert.</p>
      <form id="pw-form" class="grid-form">
        <div>
          <label>Aktuelles Passwort</label>
          <input type="password" id="cur-pw" required autocomplete="current-password">
        </div>
        <div>
          <label>Neues Passwort (min. 8 Zeichen)</label>
          <input type="password" id="new-pw" minlength="8" required autocomplete="new-password">
        </div>
        <div>
          <label>Neues Passwort bestätigen</label>
          <input type="password" id="conf-pw" minlength="8" required autocomplete="new-password">
        </div>
        <div style="display:flex;align-items:flex-end;">
          <button type="submit" class="btn-primary">Passwort speichern</button>
        </div>
      </form>
    </div>

    {admin_block}
  </div>
  <script>
    const CURRENT_USER = {json.dumps(user["username"])};
    const IS_ADMIN = {json.dumps(is_adm)};

    function showMsg(text, ok = true) {{
      const el = document.getElementById('msg-box');
      el.className = 'alert ' + (ok ? 'ok' : 'err');
      el.textContent = (ok ? '✅ ' : '⚠️ ') + text;
      el.style.display = 'block';
      window.scrollTo({{ top: 0, behavior: 'smooth' }});
    }}

    function esc(s) {{
      return String(s || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
    }}

    document.getElementById('pw-form').addEventListener('submit', async (e) => {{
      e.preventDefault();
      const cur = document.getElementById('cur-pw').value;
      const npw = document.getElementById('new-pw').value;
      const cpw = document.getElementById('conf-pw').value;
      if (npw !== cpw) return showMsg('Die neuen Passwörter stimmen nicht überein.', false);
      const res = await fetch('/api/auth/password', {{
        method: 'POST', headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ currentPassword: cur, newPassword: npw }})
      }});
      const data = await res.json().catch(() => ({{}}));
      if (!res.ok) return showMsg(data.detail || 'Fehler beim Speichern.', false);
      document.getElementById('pw-form').reset();
      showMsg('Dein Passwort wurde erfolgreich geändert!');
    }});

    async function loadUsers() {{
      if (!IS_ADMIN) return;
      const res = await fetch('/api/auth/users');
      if (!res.ok) return;
      const users = await res.json();
      const tbody = document.getElementById('users-tbody');
      tbody.innerHTML = users.map(u => {{
        const isProtected = u.username === 'berny' || u.username === CURRENT_USER;
        const roleTag = u.role === 'admin' ? '<span class="role-badge admin">👑 Admin</span>' : '<span class="role-badge">👤 User</span>';
        const roleBtn = u.username !== 'berny'
          ? `<button type="button" class="btn-sm secondary" onclick="toggleRole('${{esc(u.username)}}','${{u.role === 'admin' ? 'user' : 'admin'}}')">${{u.role === 'admin' ? '→ User' : '→ Admin'}}</button>`
          : '';
        const delBtn = !isProtected
          ? `<button type="button" class="btn-sm danger" onclick="deleteUser('${{esc(u.username)}}')">Löschen</button>`
          : '<span style="color:var(--muted);font-size:0.8rem;">Geschützt</span>';
        return `<tr>
          <td><strong>${{esc(u.username)}}</strong></td>
          <td>${{roleTag}}</td>
          <td style="color:var(--muted);font-size:0.85rem;">${{esc(u.createdAt)}}</td>
          <td>
            <div class="inline-pw">
              <input type="password" id="reset-${{esc(u.username)}}" placeholder="Neues Passwort (min. 8 Z.)" minlength="8">
              <button type="button" class="btn-sm" onclick="resetPw('${{esc(u.username)}}')">Setzen</button>
            </div>
          </td>
          <td style="text-align:right;white-space:nowrap;">${{roleBtn}} ${{delBtn}}</td>
        </tr>`;
      }}).join('');
    }}

    if (IS_ADMIN) {{
      document.getElementById('create-form').addEventListener('submit', async (e) => {{
        e.preventDefault();
        const res = await fetch('/api/auth/users', {{
          method: 'POST', headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{
            username: document.getElementById('new-user').value.trim(),
            password: document.getElementById('new-user-pw').value,
            role: document.getElementById('new-user-role').value
          }})
        }});
        const data = await res.json().catch(() => ({{}}));
        if (!res.ok) return showMsg(data.detail || 'Account konnte nicht angelegt werden.', false);
        document.getElementById('create-form').reset();
        showMsg(data.message || 'Account angelegt!');
        loadUsers();
      }});
      loadUsers();
    }}

    async function resetPw(uname) {{
      const inp = document.getElementById('reset-' + uname);
      if (!inp || inp.value.length < 8) return showMsg('Passwort muss mindestens 8 Zeichen lang sein.', false);
      const res = await fetch('/api/auth/users/' + encodeURIComponent(uname) + '/password', {{
        method: 'POST', headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ newPassword: inp.value }})
      }});
      const data = await res.json().catch(() => ({{}}));
      if (!res.ok) return showMsg(data.detail || 'Fehler.', false);
      inp.value = '';
      showMsg(data.message || 'Passwort aktualisiert!');
    }}

    async function toggleRole(uname, newRole) {{
      const res = await fetch('/api/auth/users/' + encodeURIComponent(uname) + '/role', {{
        method: 'POST', headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ role: newRole }})
      }});
      const data = await res.json().catch(() => ({{}}));
      if (!res.ok) return showMsg(data.detail || 'Fehler.', false);
      showMsg(data.message || 'Rolle geändert!');
      loadUsers();
    }}

    async function deleteUser(uname) {{
      if (!confirm('Account "' + uname + '" wirklich löschen?')) return;
      const res = await fetch('/api/auth/users/' + encodeURIComponent(uname), {{ method: 'DELETE' }});
      const data = await res.json().catch(() => ({{}}));
      if (!res.ok) return showMsg(data.detail || 'Fehler.', false);
      showMsg(data.message || 'Account gelöscht!');
      loadUsers();
    }}
  </script>
</body>
</html>"""
    return HTMLResponse(html, headers={"Cache-Control": "no-store"})


@router.get("/logout", include_in_schema=False)
def logout_redirect():
    resp = RedirectResponse(url="/login", status_code=302)
    resp.delete_cookie(key=COOKIE_NAME, path="/")
    return resp


@router.post("/api/auth/login")
def api_login(body: LoginIn, request: Request, response: Response):
    ip = _client_ip(request)
    if _is_rate_limited(ip):
        raise HTTPException(status_code=429, detail="Zu viele Fehlversuche! Bitte 15 Minuten warten.")
    uname = body.username.strip().lower()
    users = load_users()
    u = users.get(uname)
    if not u or not verify_password(body.password, u.get("salt", ""), u.get("pw_hash", "")):
        _record_failure(ip)
        raise HTTPException(status_code=401, detail="Benutzername oder Passwort ungültig.")
    _failed_attempts.pop(ip, None)
    token = create_token(uname)
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        max_age=COOKIE_MAX_AGE if body.remember else None,
        path="/",
        secure=_is_secure_request(request),
        httponly=True,
        samesite="lax",
    )
    return {"status": "ok", "username": uname, "role": u.get("role", "user")}


@router.post("/api/auth/logout")
def api_logout(response: Response):
    response.delete_cookie(key=COOKIE_NAME, path="/")
    return {"status": "ok"}


@router.get("/api/auth/me")
def api_me(request: Request):
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Nicht angemeldet.")
    return {"authenticated": True, "username": user["username"], "role": user["role"], "authEnabled": AUTH_ENABLED}


@router.post("/api/auth/password")
def api_change_password(body: PasswordChangeIn, request: Request):
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Nicht angemeldet.")
    users = load_users()
    u = users.get(user["username"])
    if not u or not verify_password(body.currentPassword, u.get("salt", ""), u.get("pw_hash", "")):
        raise HTTPException(status_code=400, detail="Aktuelles Passwort ist nicht korrekt.")
    salt, pw_hash = hash_password(body.newPassword)
    u["salt"] = salt
    u["pw_hash"] = pw_hash
    save_users(users)
    return {"status": "ok", "message": "Passwort geändert."}


def _require_admin(request: Request) -> dict:
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Nicht angemeldet.")
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Nur für Administratoren erlaubt.")
    return user


@router.get("/api/auth/users")
def api_list_users(request: Request):
    _require_admin(request)
    users = load_users()
    out = [
        {"username": k, "role": v.get("role", "user"), "createdAt": v.get("created_at", "—")}
        for k, v in sorted(users.items(), key=lambda x: (0 if x[1].get("role") == "admin" else 1, x[0]))
    ]
    return out


@router.post("/api/auth/users")
def api_create_user(body: CreateUserIn, request: Request):
    _require_admin(request)
    uname = body.username.strip().lower()
    if not USERNAME_RE.match(uname):
        raise HTTPException(status_code=422, detail="Benutzername: 2–32 Zeichen (a-z, 0-9, ., _, -).")
    users = load_users()
    if uname in users:
        raise HTTPException(status_code=409, detail=f"Account '{uname}' existiert bereits.")
    salt, pw_hash = hash_password(body.password)
    users[uname] = {
        "username": uname,
        "role": body.role,
        "salt": salt,
        "pw_hash": pw_hash,
        "created_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
    }
    save_users(users)
    return {"status": "ok", "message": f"Account '{uname}' ({body.role}) angelegt."}


@router.post("/api/auth/users/{username}/password")
def api_reset_user_password(username: str, body: ResetPasswordIn, request: Request):
    _require_admin(request)
    uname = username.strip().lower()
    users = load_users()
    if uname not in users:
        raise HTTPException(status_code=404, detail=f"Account '{uname}' nicht gefunden.")
    salt, pw_hash = hash_password(body.newPassword)
    users[uname]["salt"] = salt
    users[uname]["pw_hash"] = pw_hash
    save_users(users)
    return {"status": "ok", "message": f"Passwort für '{uname}' aktualisiert."}


@router.post("/api/auth/users/{username}/role")
def api_change_user_role(username: str, body: ChangeRoleIn, request: Request):
    _require_admin(request)
    uname = username.strip().lower()
    if uname == "berny":
        raise HTTPException(status_code=400, detail="Der Haupt-Admin 'berny' bleibt immer Admin.")
    users = load_users()
    if uname not in users:
        raise HTTPException(status_code=404, detail=f"Account '{uname}' nicht gefunden.")
    users[uname]["role"] = body.role
    save_users(users)
    return {"status": "ok", "message": f"Rolle für '{uname}' auf '{body.role}' geändert."}


@router.delete("/api/auth/users/{username}")
def api_delete_user(username: str, request: Request):
    admin = _require_admin(request)
    uname = username.strip().lower()
    if uname in ("berny", admin["username"]):
        raise HTTPException(status_code=400, detail="Haupt-Admin 'berny' und eigener Account können nicht gelöscht werden.")
    users = load_users()
    if uname not in users:
        raise HTTPException(status_code=404, detail=f"Account '{uname}' nicht gefunden.")
    users.pop(uname, None)
    save_users(users)
    return {"status": "ok", "message": f"Account '{uname}' gelöscht."}
