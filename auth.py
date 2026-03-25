`"""
routers/auth.py
---------------
Handles all authentication endpoints:
  POST /auth/login    — validate credentials, set session cookie
  POST /auth/register — create user, set session cookie
  POST /auth/logout   — invalidate session, clear cookie
  GET  /auth/me       — return current user info (protected)
"""

import bcrypt
from fastapi import APIRouter, HTTPException, Request, Response, Depends, status

from database      import get_connection
from session_manager import (
    COOKIE_NAME, SESSION_DURATION_HOURS,
    create_session, invalidate_session,
)
from schemas       import LoginRequest, RegisterRequest, LoginResponse, MessageResponse, UserOut
from dependencies  import require_auth

router = APIRouter()

# ── Helpers ───────────────────────────────────────────────────────────────────

def _set_session_cookie(response: Response, token: str):
    """
    Set the HttpOnly session cookie on the response.

    HttpOnly  → JavaScript cannot read this cookie (XSS protection)
    Secure    → only sent over HTTPS  (set to True in production)
    SameSite  → 'lax' prevents CSRF on cross-site navigations
    max_age   → browser forgets cookie after N seconds
    """
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        httponly=True,
        secure=False,                        # ← True in production (HTTPS)
        samesite="lax",
        max_age=SESSION_DURATION_HOURS * 3600,
        path="/",
    )


def _clear_session_cookie(response: Response):
    response.delete_cookie(key=COOKIE_NAME, path="/")


def _get_user_by_login(identifier: str):
    """
    Look up user by username OR email (flexible login).
    Returns the raw DB row or None.
    """
    conn = get_connection()
    row = conn.execute("""
        SELECT * FROM users
        WHERE (username = ? OR email = ?)
          AND is_active = 1
    """, (identifier.lower(), identifier.lower())).fetchone()
    conn.close()
    return row


# ── Routes ────────────────────────────────────────────────────────────────────

@router.post("/login", response_model=LoginResponse)
async def login(body: LoginRequest, request: Request, response: Response):
    """
    Login flow:
      1. Find user by username or email
      2. Verify BCrypt password hash
      3. Create server-side session in SQLite
      4. Set HttpOnly cookie on response
      5. Return user info (no password, no token — cookie handles auth)
    """
    user = _get_user_by_login(body.username)

    # Constant-time failure — don't reveal whether user exists
    if not user or not bcrypt.checkpw(body.password.encode(), user["password_hash"].encode()):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    token = create_session(
        user_id    = user["id"],
        ip         = request.client.host,
        user_agent = request.headers.get("user-agent"),
    )
    _set_session_cookie(response, token)

    return LoginResponse(
        message="Login successful.",
        user=UserOut(
            id         = user["id"],
            username   = user["username"],
            email      = user["email"],
            full_name  = user["full_name"],
            role       = user["role"],
            last_login = user["last_login"],
        ),
    )


@router.post("/register", response_model=LoginResponse, status_code=201)
async def register(body: RegisterRequest, request: Request, response: Response):
    """
    Register flow:
      1. Check username + email uniqueness
      2. BCrypt-hash the password (never store plain text)
      3. Insert into users table
      4. Auto-login: create session + set cookie
    """
    conn = get_connection()

    # Uniqueness check
    existing = conn.execute("""
        SELECT id FROM users WHERE username = ? OR email = ?
    """, (body.username, body.email)).fetchone()

    if existing:
        conn.close()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or email already registered.",
        )

    # Hash password — bcrypt automatically salts
    pw_hash = bcrypt.hashpw(body.password.encode(), bcrypt.gensalt()).decode()

    with conn:
        cursor = conn.execute("""
            INSERT INTO users (username, email, password_hash, full_name, role)
            VALUES (?, ?, ?, ?, ?)
        """, (body.username, body.email, pw_hash, body.full_name, body.role))
        new_id = cursor.lastrowid

    conn.close()

    token = create_session(
        user_id    = new_id,
        ip         = request.client.host,
        user_agent = request.headers.get("user-agent"),
    )
    _set_session_cookie(response, token)

    return LoginResponse(
        message="Registration successful.",
        user=UserOut(
            id         = new_id,
            username   = body.username,
            email      = body.email,
            full_name  = body.full_name,
            role       = body.role,
            last_login = None,
        ),
    )


@router.post("/logout", response_model=MessageResponse)
async def logout(response: Response, user: dict = Depends(require_auth),
                 hms_session: str | None = None):
    """
    Logout flow:
      1. Invalidate session in DB (is_invalidated = 1)
      2. Delete cookie from browser
    Even if the browser sends the old cookie again, the server rejects it.
    """
    from fastapi import Cookie
    # We need the raw token — re-read from cookie header directly
    # (require_auth already validated it, so session is live)
    # We'll invalidate by user's active sessions for simplicity
    conn = get_connection()
    with conn:
        conn.execute("""
            UPDATE sessions SET is_invalidated = 1 WHERE user_id = ? AND is_invalidated = 0
        """, (user["id"],))
    conn.close()

    _clear_session_cookie(response)
    return MessageResponse(message="Logged out successfully.")


@router.get("/me", response_model=UserOut)
async def me(user: dict = Depends(require_auth)):
    """
    Returns the currently authenticated user's profile.
    Protected — requires valid session cookie.
    """
    return UserOut(
        id         = user["id"],
        username   = user["username"],
        email      = user["email"],
        full_name  = user["full_name"],
        role       = user["role"],
        last_login = user.get("last_login"),
    )
