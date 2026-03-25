"""
HMS Authentication System — FastAPI + SQLite
Entry point: starts the FastAPI app, initialises DB, mounts routes.
"""

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager

from database import init_db
from app_routers import auth, dashboard


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Run DB initialisation once on startup."""
    init_db()
    yield


app = FastAPI(
    title="HMS Auth API",
    description="Healthcare Management System — Authentication with FastAPI + SQLite sessions",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],       # tighten this in production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount routers
app.include_router(auth.router,      prefix="/auth",      tags=["Authentication"])
app.include_router(dashboard.router, prefix="/dashboard", tags=["Dashboard"])

# Serve the React-style single HTML frontend
app.mount("/static", StaticFiles(directory="static"), name="static")


@app.get("/", include_in_schema=False)
async def root():
    from fastapi.responses import FileResponse
    return FileResponse("static/index.html")
