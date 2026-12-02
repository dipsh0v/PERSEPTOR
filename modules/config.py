"""
PERSEPTOR v2.0 - Central Configuration Management
All application settings, AI provider configs, and environment defaults.
"""

import os
from dataclasses import dataclass, field
from typing import List
from dotenv import load_dotenv

# Load .env file from project root
_project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(_project_root, '.env'))


@dataclass
class DatabaseConfig:
    """Database configuration."""
    path: str = ""
    busy_timeout: int = 5000

    def __post_init__(self):
        if not self.path:
            self.path = os.path.join(_project_root, "data", "perseptor.db")


@dataclass
class CacheConfig:
    """Cache configuration."""
    enabled: bool = True
    max_size: int = 100
    default_ttl: int = 3600  # seconds


@dataclass
class SecurityConfig:
    """Security configuration."""
    cors_origins: List[str] = field(default_factory=lambda: ["http://localhost:3000"])
    rate_limit_per_minute: int = 60
    max_upload_size_mb: int = 20
    session_expiry_hours: int = 24
    secret_key: str = ""

    def __post_init__(self):
        if not self.secret_key:
            self.secret_key = os.environ.get("SECRET_KEY", os.urandom(32).hex())


@dataclass
class LoggingConfig:
    """Logging configuration."""
    level: str = "INFO"
    format: str = "json"  # "json" or "text"
    file_path: str = ""
    max_file_size_mb: int = 10
    backup_count: int = 5

    def __post_init__(self):
        if not self.file_path:
            self.file_path = os.path.join(_project_root, "logs", "perseptor.log")


class AppConfig:
    """
    Central application configuration. Singleton pattern.
    Reads from environment variables with sensible defaults.
    """

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return
        self._initialized = True
        self._load_config()

    def _load_config(self):
        """Load all configuration from environment variables."""

        # Application
        self.app_name = "PERSEPTOR"
        self.version = "3.0.0"
        # Debug mode exposes the Werkzeug debugger (remote code execution), so it is opt-in.
        self.debug = os.environ.get("FLASK_DEBUG", "0").lower() in ("1", "true", "yes")
        # Bind to loopback unless told otherwise; Docker sets BACKEND_HOST=0.0.0.0 inside the container.
        self.host = os.environ.get("BACKEND_HOST", "127.0.0.1")
        self.port = int(os.environ.get("BACKEND_PORT", "5000"))

        # Models. DEFAULT_MODEL applies to the default provider; others use their registry default.
        self.default_provider = os.environ.get("DEFAULT_AI_PROVIDER", "openai")
        self.default_model = os.environ.get("DEFAULT_MODEL", "")
        # Most a single analysis or Rule Lab request may spend on model calls; 0 means no limit.
        self.max_run_cost_usd = float(os.environ.get("MAX_RUN_COST_USD", "5"))

        # Database
        self.database = DatabaseConfig(
            path=os.environ.get("DATABASE_PATH", ""),
        )

        # Cache
        self.cache = CacheConfig(
            enabled=os.environ.get("CACHE_ENABLED", "true").lower() == "true",
            max_size=int(os.environ.get("CACHE_MAX_SIZE", "100")),
            default_ttl=int(os.environ.get("CACHE_TTL", "3600")),
        )

        # Security
        cors_raw = os.environ.get("CORS_ORIGINS", "http://localhost:3000")
        self.security = SecurityConfig(
            cors_origins=[o.strip() for o in cors_raw.split(",")],
            rate_limit_per_minute=int(os.environ.get("RATE_LIMIT_PER_MINUTE", "60")),
            max_upload_size_mb=int(os.environ.get("MAX_UPLOAD_SIZE_MB", "20")),
            session_expiry_hours=int(os.environ.get("SESSION_EXPIRY_HOURS", "24")),
            secret_key=os.environ.get("SECRET_KEY", ""),
        )

        # Logging
        self.logging = LoggingConfig(
            level=os.environ.get("LOG_LEVEL", "INFO"),
            format=os.environ.get("LOG_FORMAT", "json"),
            file_path=os.environ.get("LOG_FILE_PATH", ""),
        )


# Global config instance
config = AppConfig()
