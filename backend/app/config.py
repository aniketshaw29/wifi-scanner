from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent
DEFAULT_DB_PATH = BACKEND_DIR / "data" / "wifi_scanner.db"
DEFAULT_FRONTEND_DIST = PROJECT_ROOT / "frontend" / "dist"


class Settings(BaseSettings):
    """Application settings loaded from environment variables or backend/.env."""

    model_config = SettingsConfigDict(
        env_prefix="WIFI_SCANNER_",
        env_file=str(BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "Local Wi-Fi Network Scanner"
    app_version: str = "0.3.0"
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    log_level: str = "INFO"

    db_path: Path = DEFAULT_DB_PATH
    database_url: str | None = None
    frontend_dist_dir: Path = DEFAULT_FRONTEND_DIST

    allowed_origins: list[str] = Field(
        default_factory=lambda: [
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "http://127.0.0.1:8000",
            "http://localhost:8000",
        ]
    )
    session_cookie_name: str = "wifi_scanner_session"
    session_ttl_hours: int = Field(default=168, ge=1, le=720)
    cookie_secure: bool = False
    max_scan_prefix_len: int = Field(default=22, ge=16, le=30)

    @field_validator("host")
    @classmethod
    def ensure_loopback_default_warn(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("host must not be empty")
        return stripped

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        resolved = self.db_path.expanduser().resolve()
        return f"sqlite:///{resolved}"


@lru_cache
def get_settings() -> Settings:
    return Settings()
