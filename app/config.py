"""Application settings. All secrets come from environment variables."""
from __future__ import annotations

import base64
import json
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

DEPARTMENTS = [
    "Computer Science",
    "Information Systems",
    "Business Information Systems",
    "Management Technology",
    "Cyber Security",
    "Law",
    "Business Administration",
    "Engineering",
    "Other",
]


def _bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _normalize_db_url(url: str) -> str:
    """Hosting providers often hand out postgres:// URLs; SQLAlchemy needs a driver."""
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg2://" + url[len("postgresql://"):]
    return url


class Settings:
    def __init__(self) -> None:
        self.env = os.getenv("APP_ENV", "development").lower()
        self.is_production = self.env == "production"

        db_url = os.getenv("DATABASE_URL")
        if not db_url:
            if self.is_production:
                raise RuntimeError("DATABASE_URL must be set in production (PostgreSQL).")
            db_url = f"sqlite:///{BASE_DIR / 'unicrypt.db'}"
        self.database_url = _normalize_db_url(db_url)

        self.upload_dir = Path(os.getenv("UPLOAD_DIR", str(BASE_DIR / "uploads")))
        self.max_voice_bytes = int(os.getenv("MAX_VOICE_BYTES", str(5 * 1024 * 1024)))
        self.max_avatar_bytes = int(os.getenv("MAX_AVATAR_BYTES", str(1024 * 1024)))

        self.cookie_secure = _bool("COOKIE_SECURE", self.is_production)
        self.force_https = _bool("FORCE_HTTPS", self.is_production)
        self.auto_create_tables = _bool("AUTO_CREATE_TABLES", not self.is_production)
        self.seed_demo_data = _bool("SEED_DEMO_DATA", not self.is_production)
        self.allowed_origins = [
            o.strip().rstrip("/") for o in os.getenv("ALLOWED_ORIGINS", "").split(",") if o.strip()
        ]
        self.professor_invite_code = os.getenv("PROFESSOR_INVITE_CODE") or None
        self.session_max_age = int(os.getenv("SESSION_MAX_AGE", str(8 * 3600)))

        self._load_secrets()
        (self.upload_dir / "voice").mkdir(parents=True, exist_ok=True)
        (self.upload_dir / "avatars").mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ secrets
    def _load_secrets(self) -> None:
        secret_key = os.getenv("SECRET_KEY")
        master = os.getenv("MESSAGE_MASTER_KEY")
        if self.is_production:
            if not secret_key or len(secret_key) < 32:
                raise RuntimeError("SECRET_KEY (>= 32 chars) must be set in production.")
            if not master:
                raise RuntimeError("MESSAGE_MASTER_KEY (base64, 32 bytes) must be set in production.")
        else:
            dev = self._dev_secrets()
            secret_key = secret_key or dev["secret_key"]
            master = master or dev["master_key"]
        try:
            master_bytes = base64.b64decode(master, validate=True)
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError("MESSAGE_MASTER_KEY must be valid base64.") from exc
        if len(master_bytes) != 32:
            raise RuntimeError("MESSAGE_MASTER_KEY must decode to exactly 32 bytes.")
        self.secret_key = secret_key
        self.message_master_key = master_bytes

    @staticmethod
    def _dev_secrets() -> dict:
        """Development only: generate random secrets once and keep them in a git-ignored file."""
        path = BASE_DIR / ".dev_secrets.json"
        if path.exists():
            return json.loads(path.read_text())
        data = {
            "secret_key": secrets.token_urlsafe(48),
            "master_key": base64.b64encode(secrets.token_bytes(32)).decode(),
        }
        path.write_text(json.dumps(data))
        try:
            path.chmod(0o600)
        except OSError:
            pass
        return data


settings = Settings()
