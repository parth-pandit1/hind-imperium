"""Pydantic schemas for stateless Hind Imperium analysis responses."""

from pydantic import BaseModel, Field


class HashLookupRequest(BaseModel):
    hash: str = Field(..., min_length=32, max_length=64)
