"""Pydantic schemas for Scan model."""

import datetime
import uuid
from typing import Any

from pydantic import BaseModel, ConfigDict


class ScanCreate(BaseModel):
    """Schema for creating a new scan (upload)."""

    filename: str


class ScanResponse(BaseModel):
    """Schema returned to the client after scan creation or query."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    filename: str
    sha256: str
    status: str
    progress_stage: str | None = None
    result: dict[str, Any] | None = None
    created_at: datetime.datetime
