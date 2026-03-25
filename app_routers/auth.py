import bcrypt
from fastapi import APIRouter, HTTPException, Request, Response, Depends, status

from database import get_connection
from session_manager import (
    COOKIE_NAME, SESSION_DURATION_HOURS,
    create_session, invalidate_session,
)
from schemas import LoginRequest, RegisterRequest, LoginResponse, MessageResponse, UserOut
from dependencies import require_auth

router = APIRouter()


def _set_session_cookie(response: Response, token: str):
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        httponly=True,
        secure=False,
        samesite="lax",
        max_age=SESSION_DURATION_HOURS * 3600,
        path="/",
    )


def _clear_session_cookie(response: Response):
    response.delete_cookie(key=COOKIE_NAME, path="/")


def _get_user_by_login(identifier: str):
    conn = get_connection()
    row = conn.execute("""
        SELECT * FROM users
        WHERE (username = ? OR email = ?)
          AND is_active = 1
    """, (identifier.lower(), identifier.lower())).fetchone()
    conn.close()
    return row


@router.post("/login", response_model=LoginResponse)
async def login(body: LoginRequest, request: Request, response: Response):
    user = _get_user_by_login(body.username)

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
    conn = get_connection()

    existing = conn.execute("""
        SELECT id FROM users WHERE username = ? OR email = ?
    """, (body.username, body.email)).fetchone()

    if existing:
        conn.close()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or email already registered.",
        )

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
async def logout(response: Response, user: dict = Depends(require_auth)):
    conn = get_connection()
    with conn:
        conn.execute("""
            UPDATE sessions SET is_invalidated = 1
            WHERE user_id = ? AND is_invalidated = 0
        """, (user["id"],))
    conn.close()
    _clear_session_cookie(response)
    return MessageResponse(message="Logged out successfully.")


@router.get("/me", response_model=UserOut)
async def me(user: dict = Depends(require_auth)):
    return UserOut(
        id         = user["id"],
        username   = user["username"],
        email      = user["email"],
        full_name  = user["full_name"],
        role       = user["role"],
        last_login = user.get("last_login"),
    )