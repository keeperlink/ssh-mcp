"""Pure signed host inventory schema; importing does not bootstrap the service."""
from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

_LABEL = r"^[a-z0-9][a-z0-9-]{0,62}$"
_ADDRESS = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9][A-Za-z0-9.-]*$")
_USER = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


class HostSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    alias: str = Field(pattern=_LABEL)
    address: str
    port: int = Field(ge=1, le=65535, strict=True)
    username: str
    identity_file: Path
    known_hosts_file: Path
    principals: list[str] = Field(min_length=1, max_length=16)
    # Signed host classification only; authorization remains principal + OAuth scope.
    environment: Literal["non-production", "production"]
    access: Literal["restricted", "always-granted"]
    privileged_access: Literal["none", "restricted", "always-granted"] = "none"
    max_parallel: int = Field(default=1, ge=1, le=32, strict=True)

    @field_validator("address")
    @classmethod
    def validate_address(cls, value: str) -> str:
        if not _ADDRESS.fullmatch(value) or value.startswith("-") or ".." in value:
            raise ValueError("SSH target must be a literal hostname or IPv4 address")
        try:
            ipaddress.ip_address(value)
        except ValueError:
            labels = value.split(".")
            if any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label) for label in labels):
                raise ValueError("Invalid DNS hostname")
        return value

    @field_validator("username")
    @classmethod
    def validate_user(cls, value: str) -> str:
        if not _USER.fullmatch(value):
            raise ValueError("Invalid SSH user")
        return value

    @field_validator("principals")
    @classmethod
    def validate_principals(cls, values: list[str]) -> list[str]:
        if len(values) != len(set(values)) or any(not re.fullmatch(_LABEL, name) for name in values):
            raise ValueError("Principal IDs must be explicit, unique aliases")
        return values


class InventorySpec(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    version: Literal[1]
    hosts: list[HostSpec] = Field(min_length=1, max_length=200)
