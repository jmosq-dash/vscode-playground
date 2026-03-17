"""
TOTP Authenticator v2 — Flask Backend
======================================
A web-based TOTP manager with:
  - User registration & login (PBKDF2 password hashing)
  - Encrypted TOTP secret storage (Fernet / AES)
  - REST API for the single-page frontend
  - SQLite database (local, file-based)

Run with:
    python app.py

Then open http://localhost:5000 in your browser.
"""

from flask import Flask, request, jsonify, render_template, g
from functools import wraps
from hmac import compare_digest
import sqlite3
import os
import secrets
import re

from totp_core import (
    generate_totp,
    get_time_remaining,
    validate_base32_secret,
    derive_keys,
    encrypt_secret,
    decrypt_secret,
)

# ══════════════════════════════════════════════
# App Setup
# ══════════════════════════════════════════════

app = Flask(__name__)

# Database file lives next to this script
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "totp_v2.db")

# Server-side session storage (in-memory dictionary).
# This means sessions are lost when the server restarts — acceptable for
# a local app. In v3 (Azure), we'll use a proper session store.
_sessions = {}


# ══════════════════════════════════════════════
# Database
# ══════════════════════════════════════════════

def get_db():
    """Get a database connection for the current request.

    Uses Flask's 'g' object to reuse the same connection within a single
    request, then close it automatically when the request ends.
    """
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row       # Access columns by name
        g.db.execute("PRAGMA foreign_keys = ON")  # Enable foreign key enforcement
    return g.db


@app.teardown_appcontext
def close_db(exception):
    """Automatically close the DB connection when the request finishes."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Create the database tables if they don't already exist.

    Tables:
      users          — login credentials (username + password hash + salt)
      totp_accounts  — encrypted TOTP secrets, one per service (GitHub, Google, etc.)
    """
    conn = sqlite3.connect(DB_PATH)
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT    UNIQUE NOT NULL,
            password_hash TEXT    NOT NULL,
            salt          TEXT    NOT NULL,
            created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS totp_accounts (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id          INTEGER NOT NULL,
            account_name     TEXT    NOT NULL,
            issuer           TEXT    DEFAULT '',
            encrypted_secret TEXT    NOT NULL,
            created_at       TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );
    """)
    conn.commit()
    conn.close()


# ══════════════════════════════════════════════
# Authentication Helpers
# ══════════════════════════════════════════════

def create_session(user_id, username, encryption_key):
    """Create a new auth session and return the token.

    The token is a random 64-character hex string. The session data
    (user ID, username, encryption key) is stored server-side — only
    the token is sent to the client.
    """
    token = secrets.token_hex(32)
    _sessions[token] = {
        "user_id": user_id,
        "username": username,
        "encryption_key": encryption_key,
    }
    return token


def require_auth(f):
    """Decorator that protects a route — only authenticated users can access it.

    Expects the client to send: Authorization: Bearer <token>
    If valid, the session data is available as g.session and g.token.
    """
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Not authenticated"}), 401

        token = auth_header[7:]
        session_data = _sessions.get(token)
        if session_data is None:
            return jsonify({"error": "Not authenticated"}), 401

        # Store in Flask's request-scoped 'g' object so route handlers
        # can access the current user's session data
        g.session = session_data
        g.token = token
        return f(*args, **kwargs)
    return decorated


# ══════════════════════════════════════════════
# Routes — Pages
# ══════════════════════════════════════════════

@app.route("/")
def index():
    """Serve the single-page frontend."""
    return render_template("index.html")


# ══════════════════════════════════════════════
# Routes — Auth API
# ══════════════════════════════════════════════

@app.route("/api/register", methods=["POST"])
def register():
    """Create a new user account.

    Expects JSON: { "username": "...", "password": "..." }
    Returns: { "token": "...", "username": "..." }
    """
    data = request.get_json()
    if not data:
        return jsonify({"error": "Invalid request."}), 400

    username = data.get("username", "").strip()
    password = data.get("password", "")

    # ─── Validation ───
    if not username or len(username) < 3:
        return jsonify({"error": "Username must be at least 3 characters."}), 400
    if len(username) > 50:
        return jsonify({"error": "Username must be 50 characters or fewer."}), 400
    if not re.match(r'^[a-zA-Z0-9_]+$', username):
        return jsonify({"error": "Username can only contain letters, numbers, and underscores."}), 400
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters."}), 400

    # ─── Derive password hash + encryption key ───
    salt = os.urandom(16)
    password_hash, encryption_key = derive_keys(password, salt)

    # ─── Save to database ───
    db = get_db()
    try:
        cursor = db.execute(
            "INSERT INTO users (username, password_hash, salt) VALUES (?, ?, ?)",
            (username, password_hash, salt.hex()),
        )
        db.commit()
        user_id = cursor.lastrowid
    except sqlite3.IntegrityError:
        return jsonify({"error": "Username already taken."}), 409

    # ─── Create session and return token ───
    token = create_session(user_id, username, encryption_key)
    return jsonify({"token": token, "username": username}), 201


@app.route("/api/login", methods=["POST"])
def login():
    """Authenticate an existing user.

    Expects JSON: { "username": "...", "password": "..." }
    Returns: { "token": "...", "username": "..." }
    """
    data = request.get_json()
    if not data:
        return jsonify({"error": "Invalid request."}), 400

    username = data.get("username", "").strip()
    password = data.get("password", "")

    if not username or not password:
        return jsonify({"error": "Username and password are required."}), 400

    # ─── Look up user ───
    db = get_db()
    user = db.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()

    if user is None:
        return jsonify({"error": "Invalid username or password."}), 401

    # ─── Verify password ───
    salt = bytes.fromhex(user["salt"])
    password_hash, encryption_key = derive_keys(password, salt)

    # Use constant-time comparison to prevent timing attacks
    if not compare_digest(password_hash, user["password_hash"]):
        return jsonify({"error": "Invalid username or password."}), 401

    # ─── Create session and return token ───
    token = create_session(user["id"], username, encryption_key)
    return jsonify({"token": token, "username": username})


@app.route("/api/logout", methods=["POST"])
@require_auth
def logout():
    """End the current session."""
    _sessions.pop(g.token, None)
    return jsonify({"message": "Logged out."})


# ══════════════════════════════════════════════
# Routes — TOTP Accounts API
# ══════════════════════════════════════════════

@app.route("/api/accounts", methods=["GET"])
@require_auth
def list_accounts():
    """Return all TOTP accounts for the current user (without secrets)."""
    db = get_db()
    accounts = db.execute(
        "SELECT id, account_name, issuer, created_at "
        "FROM totp_accounts WHERE user_id = ? ORDER BY created_at",
        (g.session["user_id"],),
    ).fetchall()

    return jsonify({"accounts": [dict(a) for a in accounts]})


@app.route("/api/accounts", methods=["POST"])
@require_auth
def add_account():
    """Add a new TOTP account.

    Expects JSON: { "account_name": "...", "issuer": "...", "secret": "..." }
    The secret is validated (Base32), then encrypted and stored in the DB.
    """
    data = request.get_json()
    if not data:
        return jsonify({"error": "Invalid request."}), 400

    account_name = data.get("account_name", "").strip()
    issuer = data.get("issuer", "").strip()
    secret = data.get("secret", "").strip()

    # ─── Validation ───
    if not account_name:
        return jsonify({"error": "Account name is required."}), 400
    if len(account_name) > 100:
        return jsonify({"error": "Account name must be 100 characters or fewer."}), 400
    if len(issuer) > 100:
        return jsonify({"error": "Issuer must be 100 characters or fewer."}), 400
    if not secret:
        return jsonify({"error": "Secret key is required."}), 400

    is_valid, result = validate_base32_secret(secret)
    if not is_valid:
        return jsonify({"error": result}), 400

    # ─── Encrypt and store ───
    clean_secret = result
    encrypted = encrypt_secret(clean_secret, g.session["encryption_key"])

    db = get_db()
    cursor = db.execute(
        "INSERT INTO totp_accounts (user_id, account_name, issuer, encrypted_secret) "
        "VALUES (?, ?, ?, ?)",
        (g.session["user_id"], account_name, issuer, encrypted),
    )
    db.commit()

    return jsonify({"message": "Account added.", "account_id": cursor.lastrowid}), 201


@app.route("/api/accounts/<int:account_id>", methods=["DELETE"])
@require_auth
def delete_account(account_id):
    """Delete a TOTP account by ID (only if it belongs to the current user)."""
    db = get_db()
    result = db.execute(
        "DELETE FROM totp_accounts WHERE id = ? AND user_id = ?",
        (account_id, g.session["user_id"]),
    )
    db.commit()

    if result.rowcount == 0:
        return jsonify({"error": "Account not found."}), 404

    return jsonify({"message": "Account deleted."})


# ══════════════════════════════════════════════
# Routes — OTP Generation API
# ══════════════════════════════════════════════

@app.route("/api/otp", methods=["GET"])
@require_auth
def get_all_otps():
    """Generate current OTPs for all of the user's TOTP accounts.

    Returns each account with its current 6-digit code, plus the
    time remaining until codes refresh (shared across all accounts).
    """
    db = get_db()
    accounts = db.execute(
        "SELECT id, account_name, issuer, encrypted_secret "
        "FROM totp_accounts WHERE user_id = ?",
        (g.session["user_id"],),
    ).fetchall()

    otps = []
    for account in accounts:
        try:
            secret = decrypt_secret(
                account["encrypted_secret"], g.session["encryption_key"]
            )
            otp = generate_totp(secret)
            otps.append({
                "account_id": account["id"],
                "account_name": account["account_name"],
                "issuer": account["issuer"],
                "otp": otp,
            })
        except Exception:
            # If decryption fails for one account, don't crash the whole request
            otps.append({
                "account_id": account["id"],
                "account_name": account["account_name"],
                "issuer": account["issuer"],
                "otp": "ERROR",
            })

    return jsonify({
        "otps": otps,
        "time_remaining": get_time_remaining(),
        "period": 30,
    })


# ══════════════════════════════════════════════
# Entry Point
# ══════════════════════════════════════════════

# Always initialize the database when the module is loaded.
# CREATE TABLE IF NOT EXISTS is safe to call multiple times.
# This ensures the DB exists even when Flask's debug reloader restarts the app.
init_db()

if __name__ == "__main__":
    print()
    print("  ╔═══════════════════════════════════════╗")
    print("  ║     TOTP Authenticator v2             ║")
    print("  ║     http://localhost:5000             ║")
    print("  ╚═══════════════════════════════════════╝")
    print()
    app.run(debug=True, port=5000)
