"""
routers/dashboard.py
--------------------
Example of protected routes that require authentication.
Shows how to use the require_auth dependency.
"""

from fastapi import APIRouter, Depends
from dependencies import require_auth
from database import get_connection

router = APIRouter()


@router.get("/")
async def dashboard(user: dict = Depends(require_auth)):
    """
    Main dashboard — any logged-in user can access this.
    Returns a personalised welcome + basic session info.
    """
    return {
        "message": f"Welcome to HMS, {user['full_name'] or user['username']}!",
        "role": user["role"],
        "username": user["username"],
    }


@router.get("/sessions")
async def active_sessions(user: dict = Depends(require_auth)):
    """
    Show all active sessions for the current user.
    Useful for a 'Manage sessions' / security page.
    """
    conn = get_connection()
    rows = conn.execute("""
        SELECT session_token, ip_address, created_at, last_activity, expires_at
        FROM   sessions
        WHERE  user_id = ? AND is_invalidated = 0 AND expires_at > datetime('now')
        ORDER  BY created_at DESC
    """, (user["id"],)).fetchall()
    conn.close()

    return {
        "active_sessions": [dict(r) for r in rows],
        "count": len(rows),
    }
