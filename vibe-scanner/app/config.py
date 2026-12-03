import os
from functools import lru_cache
from pathlib import Path
from pydantic import BaseModel


class Settings(BaseModel):
    """Runtime configuration for the Vibe-Scanner service."""

    LLM_BASE_URL: str = ""
    LLM_API_KEY: str = ""
    LLM_MODEL: str = "gpt-4o-mini"
    SCAN_TOOL_TIMEOUT_SECONDS: int = 180
    MAX_CONCURRENT_SCANS: int = 2
    DATA_DIR: Path = Path("data")
    TEMP_SCAN_DIR: Path = Path("/tmp/vibe-scans")
    SONAR_HOST_URL: str = ""
    SONAR_TOKEN: str = ""
    BASIC_AUTH_USER: str = ""
    BASIC_AUTH_PASS: str = ""
    TURNSTILE_SITE_KEY: str = ""
    TURNSTILE_SECRET_KEY: str = ""
    RATE_LIMIT_SCANS_PER_MINUTE: int = 10
    ENABLE_IMAGE_BUILD_SCAN: bool = False
    REPORT_RETENTION_DAYS: int = 30
    TELEGRAM_BOT_TOKEN: str = ""
    TELEGRAM_CHAT_ID: str = ""
    SESSION_SECRET: str = ""
    SESSION_TTL_SECONDS: int = 604800
    API_KEYS: str = ""
    CORS_ORIGINS: str = ""
    ENABLE_DAST_SCAN: bool = False
    ENABLE_ACTIVE_DAST: bool = False
    DAST_ALLOWLIST_HOSTS: str = ""
    DAST_TOOL: str = "auto"
    DAST_TIMEOUT_SECONDS: int = 300
    ZAP_DAEMON_URL: str = "http://zap:8080"
    ZAP_API_KEY: str = ""


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Load settings from environment variables."""
    return Settings(
        LLM_BASE_URL=os.getenv("LLM_BASE_URL", ""),
        LLM_API_KEY=os.getenv("LLM_API_KEY", ""),
        LLM_MODEL=os.getenv("LLM_MODEL", "gpt-4o-mini"),
        SCAN_TOOL_TIMEOUT_SECONDS=int(os.getenv("SCAN_TOOL_TIMEOUT_SECONDS", "180")),
        MAX_CONCURRENT_SCANS=int(os.getenv("MAX_CONCURRENT_SCANS", "2")),
        DATA_DIR=Path(os.getenv("DATA_DIR", "data")),
        TEMP_SCAN_DIR=Path(os.getenv("TEMP_SCAN_DIR", "/tmp/vibe-scans")),
        SONAR_HOST_URL=os.getenv("SONAR_HOST_URL", ""),
        SONAR_TOKEN=os.getenv("SONAR_TOKEN", ""),
        BASIC_AUTH_USER=os.getenv("BASIC_AUTH_USER", ""),
        BASIC_AUTH_PASS=os.getenv("BASIC_AUTH_PASS", ""),
        TURNSTILE_SITE_KEY=os.getenv("TURNSTILE_SITE_KEY", ""),
        TURNSTILE_SECRET_KEY=os.getenv("TURNSTILE_SECRET_KEY", ""),
        RATE_LIMIT_SCANS_PER_MINUTE=int(os.getenv("RATE_LIMIT_SCANS_PER_MINUTE", "10")),
        ENABLE_IMAGE_BUILD_SCAN=os.getenv("ENABLE_IMAGE_BUILD_SCAN", "false").lower() == "true",
        REPORT_RETENTION_DAYS=int(os.getenv("REPORT_RETENTION_DAYS", "30")),
        TELEGRAM_BOT_TOKEN=os.getenv("TELEGRAM_BOT_TOKEN", ""),
        TELEGRAM_CHAT_ID=os.getenv("TELEGRAM_CHAT_ID", ""),
        SESSION_SECRET=os.getenv("SESSION_SECRET", ""),
        SESSION_TTL_SECONDS=int(os.getenv("SESSION_TTL_SECONDS", "604800")),
        API_KEYS=os.getenv("API_KEYS", ""),
        CORS_ORIGINS=os.getenv("CORS_ORIGINS", ""),
        ENABLE_DAST_SCAN=os.getenv("ENABLE_DAST_SCAN", "false").lower() == "true",
        ENABLE_ACTIVE_DAST=os.getenv("ENABLE_ACTIVE_DAST", "false").lower() == "true",
        DAST_ALLOWLIST_HOSTS=os.getenv("DAST_ALLOWLIST_HOSTS", ""),
        DAST_TOOL=os.getenv("DAST_TOOL", "auto"),
        DAST_TIMEOUT_SECONDS=int(os.getenv("DAST_TIMEOUT_SECONDS", "300")),
        ZAP_DAEMON_URL=os.getenv("ZAP_DAEMON_URL", "http://zap:8080"),
        ZAP_API_KEY=os.getenv("ZAP_API_KEY", ""),
    )
