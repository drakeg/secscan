"""Tenant-scoped white-label identity, independent of scanner vendor attribution."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import sqlite3

from pydantic import BaseModel, Field, field_validator


_COLOR = re.compile(r"^#[0-9a-fA-F]{6}$")


class BrandingUpdate(BaseModel):
    company_name: str = Field(min_length=1, max_length=80)
    tagline: str = Field(default="Security workspace", max_length=120)
    accent_color: str = Field(default="#16a34a", min_length=7, max_length=7)

    @field_validator("company_name", "tagline")
    @classmethod
    def no_control_characters(cls, value: str) -> str:
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("branding text must contain no control characters")
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("branding text must be nonblank")
        return cleaned

    @field_validator("accent_color")
    @classmethod
    def validate_color(cls, value: str) -> str:
        if not _COLOR.fullmatch(value):
            raise ValueError("accent_color must be a six-digit hex color")
        return value.lower()


@dataclass(frozen=True)
class Branding:
    company_name: str = "secscan"
    tagline: str = "Security workspace"
    accent_color: str = "#16a34a"

    def public(self) -> dict[str, str]:
        return {
            "company_name": self.company_name,
            "tagline": self.tagline,
            "accent_color": self.accent_color,
        }


class TenantBrandingStore:
    def __init__(self, database: Path) -> None:
        self.database = database
        self.database.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS tenant_branding (
                   tenant_id TEXT PRIMARY KEY,
                   company_name TEXT NOT NULL,
                   tagline TEXT NOT NULL,
                   accent_color TEXT NOT NULL
                )"""
            )

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.database)

    def get(self, tenant_id: str) -> Branding:
        if not tenant_id:
            return Branding()
        with self._connect() as connection:
            row = connection.execute(
                "SELECT company_name, tagline, accent_color FROM tenant_branding WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
        return Branding(*row) if row is not None else Branding()

    def put(self, tenant_id: str, update: BrandingUpdate) -> Branding:
        if not tenant_id:
            raise ValueError("authenticated tenant required")
        branding = Branding(**update.model_dump())
        with self._connect() as connection:
            connection.execute(
                """INSERT INTO tenant_branding (tenant_id, company_name, tagline, accent_color)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(tenant_id) DO UPDATE SET
                     company_name=excluded.company_name,
                     tagline=excluded.tagline,
                     accent_color=excluded.accent_color""",
                (tenant_id, branding.company_name, branding.tagline, branding.accent_color),
            )
        return branding
