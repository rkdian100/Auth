"""
session_manager.py
------------------
All session lifecycle logic lives here — create, validate, invalidate.

HOW SESSIONS WORK (theory recap):
  1. User logs in  →  server generates a random token (UUID4)
  2. Token is saved in the `sessions` DB table with an expiry timestamp
  3. Token is set as an HttpOnly cookie in the browser response
  4. On every protected request:
       - Browser sends cookie automatically
       - Server reads token, queries DB, checks expiry + invalidation
       - If valid → user is authenticated; if not → 401
  5. On logout  →  is_invalidated = 1  (token useless even if cookie lingers)

This is stateful session auth. The server is the source of truth.
"""

import uuid
from datetime import datetime, timedelta
from database import get_connection

SESSION_DURATION_HOURS = 8      # sessions live for 8 hours (healthcare shift)
COOKIE_NAME            = "hms_session"


def create_session(user_id: int, ip: str = None, user_agent: str = None) -> str:
    """
    Generate a new session token, persist it, return the token string.
    The token is what goes into the Set-Cookie header.
    """
    token      = str(uuid.uuid4())                              # random, unguessable
    expires_at = datetime.utcnow() + timedelta(hours=SESSION_DURATION_HOURS)

    conn = get_connection()
    with conn:
        conn.execute("""
            INSERT INTO sessions (session_token, user_id, ip_address, user_agent, expires_at)
            VALUES (?, ?, ?, ?, ?)
        """, (token, user_id, ip, user_agent, expires_at.isoformat()))

        # Update last_login on the user record
        conn.execute("""
            UPDATE users SET last_login = datetime('now') WHERE id = ?
        """, (user_id,))
    conn.close()
    return token


def get_session_user(token: str) -> dict | None:
    """
    Validate a session token and return the associated user row.
    Returns None if:
      - Token doesn't exist
      - Session is invalidated (logged out)
      - Session has expired
    """
    if not token:
        return None

    conn = get_connection()
    row = conn.execute("""
        SELECT s.session_token, s.expires_at, s.is_invalidated,
               u.id, u.username, u.email, u.full_name, u.role, u.is_active
        FROM   sessions s
        JOIN   users    u ON u.id = s.user_id
        WHERE  s.session_token = ?
    """, (token,)).fetchone()

    if not row:
        conn.close()
        return None

    # Check invalidation and expiry
    if row["is_invalidated"] or not row["is_active"]:
        conn.close()
        return None

    if datetime.utcnow() > datetime.fromisoformat(row["expires_at"]):
        # Expired — clean up silently
        with conn:
            conn.execute("UPDATE sessions SET is_invalidated=1 WHERE session_token=?", (token,))
        conn.close()
        return None

    # Bump last_activity (sliding window — optional)
    with conn:
        conn.execute("""
            UPDATE sessions SET last_activity = datetime('now') WHERE session_token = ?
        """, (token,))

    conn.close()
    return dict(row)


def invalidate_session(token: str):
    """
    Logout: mark session as invalidated in DB.
    Even if the browser still has the cookie, the server will reject it.
    This is the key advantage of server-side sessions over JWTs.
    """
    conn = get_connection()
    with conn:
        conn.execute("""
            UPDATE sessions SET is_invalidated = 1 WHERE session_token = ?
        """, (token,))
    conn.close()


def purge_expired_sessions():
    """
    Housekeeping — call this from a scheduled job (e.g. APScheduler)
    to keep the sessions table lean.
    """
    conn = get_connection()
    with conn:
        conn.execute("""
            DELETE FROM sessions
            WHERE expires_at < datetime('now') OR is_invalidated = 1
        """)
    conn.close()
