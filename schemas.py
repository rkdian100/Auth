"""
schemas.py
----------
Pydantic models used for request validation and response shaping.
FastAPI uses these to auto-generate the /docs OpenAPI UI.
"""

import re
from pydantic import BaseModel, EmailStr, field_validator


# ── REQUEST BODIES ────────────────────────────────────────────────────────────

class LoginRequest(BaseModel):
    username: str       # accepts username OR email (we check both in router)
    password: str

    model_config = {"str_strip_whitespace": True}


class RegisterRequest(BaseModel):
    username:  str
    email:     EmailStr
    password:  str
    full_name: str
    role:      str = "staff"

    model_config = {"str_strip_whitespace": True}

    @field_validator("username")
    @classmethod
    def username_valid(cls, v):
        if len(v) < 3:
            raise ValueError("Username must be at least 3 characters")
        if not re.match(r"^[a-zA-Z0-9._-]+$", v):
            raise ValueError("Username may only contain letters, numbers, . _ -")
        return v.lower()

    @field_validator("password")
    @classmethod
    def password_strength(cls, v):
        errors = []
        if len(v) < 8:          errors.append("at least 8 characters")
        if not re.search(r"[A-Z]", v): errors.append("one uppercase letter")
        if not re.search(r"[0-9]", v): errors.append("one digit")
        if not re.search(r"[!@#$%^&*]", v): errors.append("one special character")
        if errors:
            raise ValueError("Password must contain: " + ", ".join(errors))
        return v

    @field_validator("role")
    @classmethod
    def role_valid(cls, v):
        allowed = {"staff", "admin", "doctor"}
        if v not in allowed:
            raise ValueError(f"Role must be one of {allowed}")
        return v


# ── RESPONSE BODIES ───────────────────────────────────────────────────────────

class UserOut(BaseModel):
    id:         int
    username:   str
    email:      str
    full_name:  str | None
    role:       str
    last_login: str | None


class LoginResponse(BaseModel):
    message: str
    user:    UserOut


class MessageResponse(BaseModel):
    message: str
