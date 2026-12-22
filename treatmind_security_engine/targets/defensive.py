"""Targets for defensive (Blue Team) analysis of local evidence.

A file or directory target is in scope when its *resolved* path equals an
authorized scope entry or lies beneath an authorized directory. Resolving first
means a symbolic link cannot carry an analysis outside the authorized location.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .base_target import BaseTarget

DEFAULT_MAX_EVIDENCE_BYTES = 256 * 1024 * 1024
LOCAL_HOST_NAMES = frozenset({"localhost", "127.0.0.1", "::1"})


def maximum_evidence_bytes() -> int:
    raw = os.getenv("TREATMIND_MAX_EVIDENCE_BYTES", str(DEFAULT_MAX_EVIDENCE_BYTES))
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError("TREATMIND_MAX_EVIDENCE_BYTES must be an integer") from exc
    if value <= 0:
        raise ValueError("TREATMIND_MAX_EVIDENCE_BYTES must be positive")
    return value


@dataclass
class LocalPathTarget(BaseTarget):
    """Shared validation for targets that name one local path."""

    def _resolved(self) -> Path:
        return Path(self.identifier).expanduser().resolve()

    def scope_matches(self, rule: str) -> bool:
        if not rule.strip():
            return False
        try:
            requested = self._resolved()
            allowed = Path(rule.strip()).expanduser().resolve()
        except (OSError, RuntimeError):
            return False
        return requested == allowed or (allowed.is_dir() and requested.is_relative_to(allowed))


@dataclass
class LocalFileTarget(LocalPathTarget):
    target_type: str = "artifact"

    def validate(self) -> None:
        path = self._resolved()
        if not path.is_file():
            raise ValueError(f"{self.target_type} target must be an existing regular file")
        if path.stat().st_size > maximum_evidence_bytes():
            raise ValueError("evidence file exceeds the configured maximum size")
        super().validate()


@dataclass
class ArtifactTarget(LocalFileTarget):
    """Any suspicious or unknown file. The file is read, never executed."""
    target_type: str = "artifact"


@dataclass
class LogTarget(LocalFileTarget):
    """Text or JSON log export (syslog, auth.log, JSON lines, CloudTrail)."""
    target_type: str = "log"


@dataclass
class ConfigTarget(LocalFileTarget):
    """Service or container configuration file."""
    target_type: str = "config"


@dataclass
class ManifestTarget(LocalFileTarget):
    """Pinned Python dependency manifest (requirements format)."""
    target_type: str = "manifest"


@dataclass
class CertificateTarget(LocalFileTarget):
    """PEM or DER X.509 certificate. Private keys are not accepted."""
    target_type: str = "certificate"


@dataclass
class MemoryTarget(LocalPathTarget):
    """Memory image. Images are large, so the evidence size limit does not apply."""
    target_type: str = "memory"

    def validate(self) -> None:
        if not self._resolved().is_file():
            raise ValueError("memory target must be an existing regular file")
        super().validate()


@dataclass
class DirectoryTarget(LocalPathTarget):
    target_type: str = "directory"

    def validate(self) -> None:
        if not self._resolved().is_dir():
            raise ValueError("directory target must be an existing directory")
        super().validate()


@dataclass
class HostTarget(BaseTarget):
    """The machine TreatMind runs on. Remote hosts are deliberately unsupported."""
    target_type: str = "host"

    def validate(self) -> None:
        if self.identifier.strip().casefold() not in LOCAL_HOST_NAMES:
            raise ValueError("host target must be localhost; remote host inspection is not supported")
        super().validate()

    def scope_matches(self, rule: str) -> bool:
        return rule.strip().casefold() in LOCAL_HOST_NAMES
