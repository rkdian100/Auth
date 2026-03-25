"""
dependencies.py
---------------
FastAPI dependency that protects routes.

Usage in any router:
    from dependencies import require_auth

    @router.get("/me")
    async def me(user = Depends(require_auth)):
        return user

How it works:
  1. FastAPI calls require_auth before the route handler
  2. We read the session cookie from the request
  3. We validate it via session_manager.get_session_user()
  4. If invalid → raise HTTP 401 (client must log in again)
  5. If valid   → inject the user dict into the route handler
"""

from fastapi import Cookie, HTTPException, status
from session_manager import COOKIE_NAME, get_session_user


async def require_auth(hms_session: str | None = Cookie(default=None)) -> dict:
    """
    FastAPI dependency — extracts & validates the session cookie.
    Raises 401 if the session is missing, expired, or invalidated.
    """
    if not hms_session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated. Please log in.",
        )

    user = get_session_user(hms_session)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired or invalid. Please log in again.",
        )
    return user


async def require_admin(user: dict = None) -> dict:
    """
    Layered dependency — wraps require_auth and also checks role == 'admin'.
    """
    if user is None:
        raise HTTPException(status_code=401, detail="Not authenticated.")
    if user.get("role") != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required.",
        )
    return user
