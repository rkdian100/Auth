"""
database.py
-----------
Manages the SQLite connection and creates two tables on first run:

  users         — stores credentials (bcrypt-hashed password)
  sessions      — stores server-side session tokens (cookie value → user_id)

WHY TWO TABLES?
  Keeping sessions in the DB (not just in-memory) means sessions survive
  an app restart, and you can query / audit them from SQL — very useful
  in a healthcare context where every access must be traceable.
"""

import sqlite3
import os

DB_PATH = os.getenv("DB_PATH", "hms_auth.db")


def get_connection() -> sqlite3.Connection:
    """Return a SQLite connection with Row factory (access cols by name)."""
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")   # better concurrent reads
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    """
    Create tables if they don't exist.
    Called once at application startup (lifespan hook in main.py).
    """
    conn = get_connection()
    with conn:
        # ── USERS TABLE ──────────────────────────────────────────────────
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT    NOT NULL UNIQUE,
                email         TEXT    NOT NULL UNIQUE,
                password_hash TEXT    NOT NULL,           -- BCrypt hash
                full_name     TEXT,
                role          TEXT    DEFAULT 'staff',    -- staff | admin | doctor
                is_active     INTEGER DEFAULT 1,
                created_at    TEXT    DEFAULT (datetime('now')),
                last_login    TEXT
            )
        """)

        # ── SESSIONS TABLE ────────────────────────────────────────────────
        # session_token  : the random UUID stored in the browser cookie
        # expires_at     : server enforces expiry (even if cookie survives)
        # is_invalidated : set to 1 on logout (immediate revocation)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                session_token   TEXT    NOT NULL UNIQUE,
                user_id         INTEGER NOT NULL REFERENCES users(id),
                ip_address      TEXT,
                user_agent      TEXT,
                created_at      TEXT    DEFAULT (datetime('now')),
                last_activity   TEXT    DEFAULT (datetime('now')),
                expires_at      TEXT    NOT NULL,
                is_invalidated  INTEGER DEFAULT 0
            )
        """)

        # ── SEED: default admin user (for demo) ──────────────────────────
        # password = Admin@123  (bcrypt hash below)
        import bcrypt
        demo_hash = bcrypt.hashpw(b"Admin@123", bcrypt.gensalt()).decode()
        conn.execute("""
            INSERT OR IGNORE INTO users (username, email, password_hash, full_name, role)
            VALUES (?, ?, ?, ?, ?)
        """, ("raj.dev", "raj@medcore.in", demo_hash, "Raj Kumar", "admin"))

    conn.close()
    print("[DB] Tables ready. Demo user: raj.dev / Admin@123")
