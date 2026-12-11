"""Shared scanner context and path utilities."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True)
class ScanContext:
    """Contextual metadata passed into scanners."""

    root_dir: Path | None = None
    layer_digest: str | None = None
    virtual_prefix: str | None = None

    def format_location(self, file_path: Path) -> str:
        """Format a clean relative or virtual location string."""
        if self.root_dir is not None:
            try:
                rel = file_path.resolve().relative_to(self.root_dir.resolve()).as_posix()
            except ValueError:
                rel = file_path.as_posix()
        else:
            rel = file_path.as_posix()

        if self.virtual_prefix:
            prefix = self.virtual_prefix.rstrip("/")
            rel_clean = rel.lstrip("/")
            return f"{prefix}/{rel_clean}"
        return rel
