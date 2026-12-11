"""Scan orchestrator: target auto-detection, directory traversal, and aggregation."""

from __future__ import annotations

import fnmatch
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cbom_scanner import __version__
from cbom_scanner.aggregator import aggregate_findings
from cbom_scanner.catalog import AlgorithmCatalog
from cbom_scanner.models import RawFinding, ScanResult
from cbom_scanner.rules_loader import RuleBundle, load_rules
from cbom_scanner.scanners.base import ScanContext
from cbom_scanner.scanners.binary_lief import BinaryLIEFScanner
from cbom_scanner.scanners.certs_tls import CertsTLSScanner
from cbom_scanner.scanners.manifests import ManifestScanner
from cbom_scanner.scanners.oci_container import OCIContainerScanner, is_container_tarball
from cbom_scanner.scanners.source_ast import SourceASTScanner

DEFAULT_EXCLUDE_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "target",
        "dist",
        "build",
    }
)

_FILE_PATH_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".mjs",
        ".cjs",
        ".jsx",
        ".ts",
        ".mts",
        ".cts",
        ".tsx",
        ".go",
        ".rs",
        ".tar",
        ".gz",
        ".tgz",
        ".pem",
        ".crt",
        ".cer",
        ".der",
        ".conf",
        ".cnf",
        ".cfg",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".txt",
        ".lock",
        ".mod",
        ".so",
        ".dylib",
        ".dll",
        ".exe",
        ".bin",
        ".out",
        ".o",
        ".node",
    }
)


def _looks_like_local_path(target: str) -> bool:
    if target.startswith(("/", "./", "../", "~/", ".\\", "\\")):
        return True
    if len(target) >= 3 and target[1] == ":" and target[2] in ("/", "\\"):
        return True
    p = Path(target)
    if p.suffix.lower() in _FILE_PATH_EXTENSIONS and ":" not in target:
        return True
    return bool(":" not in target and p.parent != Path(".") and p.parent.exists())


class ScanOrchestrator:
    """Coordinates scanning across source files, manifests, binaries, certs, and OCI containers."""

    def __init__(
        self,
        rules: RuleBundle | None = None,
        custom_rules_dir: Path | None = None,
        max_workers: int = 4,
    ) -> None:
        self.rules = rules or load_rules(custom_rules_dir)
        self.catalog = AlgorithmCatalog(self.rules.algorithms)
        self.source_scanner = SourceASTScanner(self.rules)
        self.manifest_scanner = ManifestScanner(self.rules)
        self.binary_scanner = BinaryLIEFScanner(self.rules)
        self.certs_scanner = CertsTLSScanner()
        self.oci_scanner = OCIContainerScanner()
        self.max_workers = max_workers

    def scan_file(self, path: Path, context: ScanContext | None = None) -> list[RawFinding]:
        """Dispatch a single file to all applicable scanners."""
        findings: list[RawFinding] = []
        if self.source_scanner.supports_file(path):
            findings.extend(self.source_scanner.scan_file(path, context))
        if self.manifest_scanner.supports_file(path):
            findings.extend(self.manifest_scanner.scan_file(path, context))
        if self.certs_scanner.supports_file(path):
            findings.extend(self.certs_scanner.scan_file(path, context))
        if self.binary_scanner.supports_file(path):
            findings.extend(self.binary_scanner.scan_file(path, context))
        return findings

    def _safe_scan_file(
        self, path: Path, context: ScanContext | None
    ) -> tuple[list[RawFinding], str | None]:
        try:
            return self.scan_file(path, context), None
        except Exception as exc:
            return [], f"Error scanning {path}: {exc}"

    def _matches_user_exclude(self, rel_path: str, name: str, excludes: list[str]) -> bool:
        return any(fnmatch.fnmatch(rel_path, pat) or fnmatch.fnmatch(name, pat) for pat in excludes)

    def _is_dir_excluded(self, rel_path: str, name: str, excludes: list[str]) -> bool:
        if name in DEFAULT_EXCLUDE_DIRS:
            return True
        return self._matches_user_exclude(rel_path, name, excludes)

    def _collect_files(self, root: Path, excludes: list[str]) -> list[Path]:
        files: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(root):
            cur = Path(dirpath)
            rel_dir = cur.relative_to(root).as_posix()
            dirnames[:] = [
                d
                for d in sorted(dirnames)
                if not self._is_dir_excluded(f"{rel_dir}/{d}" if rel_dir != "." else d, d, excludes)
            ]
            for fname in sorted(filenames):
                rel_file = f"{rel_dir}/{fname}" if rel_dir != "." else fname
                if not self._matches_user_exclude(rel_file, fname, excludes):
                    files.append(cur / fname)
        return files

    def scan(
        self,
        target: str,
        excludes: list[str] | None = None,
        allow_pull: bool = True,
    ) -> ScanResult:
        """Auto-detect target type and execute the appropriate scanning pipeline."""
        exclude_patterns = excludes or []
        path = Path(target)
        raw_findings: list[RawFinding] = []
        errors: list[str] = []
        files_scanned = 0

        def _container_exclude(rel_path: str) -> bool:
            if not exclude_patterns:
                return False
            name = Path(rel_path).name
            return self._matches_user_exclude(rel_path, name, exclude_patterns)

        if path.exists():
            if path.is_dir():
                target_type = "directory"
                files = self._collect_files(path, exclude_patterns)
                files_scanned = len(files)
                ctx = ScanContext(root_dir=path)
                if self.max_workers > 1 and len(files) > 8:
                    with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
                        for batch, err in pool.map(lambda f: self._safe_scan_file(f, ctx), files):
                            raw_findings.extend(batch)
                            if err:
                                errors.append(err)
                else:
                    for f in files:
                        batch, err = self._safe_scan_file(f, ctx)
                        raw_findings.extend(batch)
                        if err:
                            errors.append(err)
            elif is_container_tarball(path):
                target_type = "oci_tarball"
                files_scanned = 1
                try:
                    raw_findings.extend(
                        self.oci_scanner.scan_tarball(
                            path, self.scan_file, exclude_cb=_container_exclude
                        )
                    )
                except Exception as exc:
                    errors.append(str(exc))
            else:
                target_type = "file"
                files_scanned = 1
                ctx = ScanContext(root_dir=path.parent)
                batch, err = self._safe_scan_file(path, ctx)
                raw_findings.extend(batch)
                if err:
                    errors.append(err)
        elif _looks_like_local_path(target):
            target_type = "missing"
            errors.append(f"Target path not found: {target}")
        else:
            target_type = "container_image"
            try:
                raw_findings.extend(
                    self.oci_scanner.export_and_scan_image_ref(
                        target,
                        self.scan_file,
                        allow_pull=allow_pull,
                        exclude_cb=_container_exclude,
                    )
                )
            except Exception as exc:
                errors.append(str(exc))

        assets = aggregate_findings(raw_findings, self.catalog)
        stats = {
            "files_scanned": files_scanned,
            "raw_findings": len(raw_findings),
            "unique_assets": len(assets),
            "broken": sum(1 for a in assets if a.risk_level.value == "broken"),
            "weak": sum(1 for a in assets if a.risk_level.value == "weak"),
            "quantum_vulnerable": sum(
                1 for a in assets if a.risk_level.value == "quantum_vulnerable"
            ),
            "quantum_safe": sum(1 for a in assets if a.risk_level.value == "quantum_safe"),
            "unknown": sum(1 for a in assets if a.risk_level.value == "unknown"),
        }

        return ScanResult(
            target=target,
            target_type=target_type,
            scanner_version=__version__,
            assets=assets,
            errors=errors,
            stats=stats,
        )
