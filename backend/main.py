"""Root ASGI entrypoint (`uvicorn main:app --host 0.0.0.0 --port $PORT --workers 1`)."""

from app.main import app

__all__ = ["app"]
