"""Application settings loaded from environment variables."""

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Stateless backend configuration."""

    APP_NAME: str = "Hind Imperium"
    DEBUG: bool = False
    MAX_UPLOAD_SIZE_MB: int = 32

    # External threat intelligence APIs (optional)
    VT_API_KEY: str = ""
    MALWAREBAZAAR_AUTH_KEY: str = ""

    # VirusTotal free-tier quotas (process-wide)
    VT_RATE_LIMIT_RPM: int = 4
    VT_RATE_LIMIT_RPD: int = 500

    # Allowed frontend origins (no wildcard)
    CORS_ORIGINS: list[str] = ["http://localhost:3000"]

    model_config = {"env_file": ".env", "extra": "ignore"}


settings = Settings()
