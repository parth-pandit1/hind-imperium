"""Scan model — represents a submitted file analysis."""

import datetime
import uuid
from typing import Any

from sqlalchemy import DateTime, Integer, JSON, String, Uuid, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Shared declarative base for all models."""

    pass


class Scan(Base):
    """A single malware scan record."""

    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(
        Uuid(as_uuid=False), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    filename: Mapped[str] = mapped_column(String(512), nullable=False)
    size: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    md5: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    sha1: Mapped[str] = mapped_column(String(40), nullable=False, default="")
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="queued"
    )
    progress_stage: Mapped[str] = mapped_column(
        String(64), nullable=False, default="queued"
    )
    error: Mapped[str | None] = mapped_column(
        String(1024), nullable=True, default=None
    )
    file_path: Mapped[str | None] = mapped_column(
        String(1024), nullable=True, default=None
    )
    result: Mapped[dict[str, Any] | None] = mapped_column(
        JSON, nullable=True, default=None
    )
    created_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.datetime.now(datetime.timezone.utc),
        server_default=func.now(),
        nullable=False,
    )
    completed_at: Mapped[datetime.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )

    def __repr__(self) -> str:
        return f"<Scan {self.id} filename={self.filename!r} status={self.status!r}>"
