"""Application settings loaded from environment variables."""

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Central configuration — values come from env vars / .env file."""

    # App
    APP_NAME: str = "Hind Imperium"
    DEBUG: bool = False
    API_HOST: str = "0.0.0.0"
    API_PORT: int = 8000

    # Database
    DATABASE_URL: str = "postgresql+psycopg2://hind:hind@postgres:5432/hind_imperium"

    # Redis
    REDIS_URL: str = "redis://redis:6379/0"

    # File upload
    MAX_UPLOAD_SIZE_MB: int = 32
    UPLOAD_DIR: str = "/tmp/hind_uploads"
    FILE_RETENTION_HOURS: int = 24

    # External APIs (optional)
    VIRUSTOTAL_API_KEY: str = ""
    MALWAREBAZAAR_API_KEY: str = ""

    # Ollama
    OLLAMA_BASE_URL: str = "http://ollama:11434"
    OLLAMA_MODEL: str = "mistral"

    # Rate limiting — VirusTotal free tier
    VT_RATE_LIMIT_RPM: int = 4
    VT_RATE_LIMIT_RPD: int = 500

    # Cache TTL (seconds)
    REDIS_CACHE_TTL: int = 86400  # 24 hours

    # CORS
    CORS_ORIGINS: list[str] = ["http://localhost:3000"]

    model_config = {"env_file": ".env", "extra": "ignore"}


settings = Settings()
