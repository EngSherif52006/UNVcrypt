from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from starlette.middleware.sessions import SessionMiddleware

from . import chat
from .config import settings
from .database import SessionLocal, init_db
from .routes import auth, conversations, encryption, keys, messages, pages, users, voice

BASE = Path(__file__).resolve().parent

CSP = (
    "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; font-src 'self' https://cdn.jsdelivr.net data:; "
    "img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self' ws: wss:; "
    "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    if settings.auto_create_tables:
        init_db()
    if settings.seed_demo_data:
        from .seed import seed_demo
        seed_demo()
    yield


app = FastAPI(
    title="UniCrypt", version="1.0.0", lifespan=lifespan,
    docs_url=None if settings.is_production else "/docs", redoc_url=None,
    openapi_url=None if settings.is_production else "/openapi.json",
)

app.add_middleware(
    SessionMiddleware, secret_key=settings.secret_key, session_cookie="unicrypt_session",
    max_age=settings.session_max_age, same_site="lax", https_only=settings.cookie_secure,
)


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    if settings.force_https and request.url.path != "/health":
        if request.headers.get("x-forwarded-proto", "https") == "http":
            return RedirectResponse(str(request.url.replace(scheme="https")), status_code=301)
    response = await call_next(request)
    h = response.headers
    h["Content-Security-Policy"] = CSP
    h["X-Content-Type-Options"] = "nosniff"
    h["X-Frame-Options"] = "DENY"
    h["Referrer-Policy"] = "same-origin"
    h["Permissions-Policy"] = "microphone=(self), camera=(), geolocation=()"
    if settings.is_production:
        h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.get("/health", include_in_schema=False)
def health():
    try:
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001
        return JSONResponse({"status": "error", "database": False}, status_code=503)
    return {"status": "ok", "database": True}


app.mount("/static", StaticFiles(directory=str(BASE / "static")), name="static")
app.mount("/media/avatars", StaticFiles(directory=str(settings.upload_dir / "avatars")), name="avatars")

for module in (auth, users, keys, conversations, messages, voice, encryption):
    app.include_router(module.router)
app.include_router(chat.router)
app.include_router(pages.router)
