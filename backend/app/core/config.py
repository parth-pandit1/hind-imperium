"""Application settings loaded from environment variables."""

import json
from typing import Any

from pydantic import field_validator
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Stateless backend configuration."""

    APP_NAME: str = "Hind Imperium"
    DEBUG: bool = False
    MAX_UPLOAD_SIZE_MB: int = 32

    # External threat intelligence APIs (optional)
    VT_API_KEY: str = ""
    ABUSECH_AUTH_KEY: str = ""
    MALWAREBAZAAR_AUTH_KEY: str = ""

    # VirusTotal free-tier quotas (process-wide)
    VT_RATE_LIMIT_RPM: int = 4
    VT_RATE_LIMIT_RPD: int = 500

    # Allowed frontend origins (comma-separated string or JSON list, no wildcard)
    CORS_ORIGINS: list[str] | str = ["http://localhost:3000"]

    @property
    def abusech_key(self) -> str:
        """Return configured abuse.ch Auth-Key, falling back to legacy MALWAREBAZAAR_AUTH_KEY."""
        return (self.ABUSECH_AUTH_KEY or self.MALWAREBAZAAR_AUTH_KEY).strip()

    @field_validator("CORS_ORIGINS", mode="after")
    @classmethod
    def parse_cors_origins(cls, value: Any) -> list[str]:
        if isinstance(value, str):
            trimmed = value.strip()
            if trimmed.startswith("["):
                parsed = json.loads(trimmed)
                origins = [str(item).strip() for item in parsed]
            else:
                origins = [part.strip() for part in trimmed.split(",") if part.strip()]
        else:
            origins = [str(item).strip() for item in value]
        return [o for o in origins if o and o != "*"]

    model_config = {"env_file": (".env", "../.env"), "extra": "ignore"}


settings = Settings()
