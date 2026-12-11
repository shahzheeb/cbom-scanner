"""Dependency manifest and lockfile scanner for Python, JS/TS, Go, and Rust."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from cbom_scanner.models import AssetType, Occurrence, RawFinding, SourceKind
from cbom_scanner.rules_loader import RuleBundle
from cbom_scanner.scanners.base import ScanContext

_MANIFEST_FILENAMES: frozenset[str] = frozenset(
    {
        "pyproject.toml",
        "uv.lock",
        "package.json",
        "package-lock.json",
        "go.mod",
        "Cargo.toml",
        "Cargo.lock",
    }
)

_REQ_NAME_RE = re.compile(r"^([A-Za-z0-9_.\-]+)")


def _norm_pkg(name: str) -> str:
    return re.sub(r"[_.]+", "-", name.strip().lower())


class ManifestScanner:
    """Extracts cryptographic library dependencies from package manifests & lockfiles."""

    def __init__(self, rules: RuleBundle) -> None:
        self._rules = rules

    def supports_file(self, path: Path) -> bool:
        """Return True if path is a recognized dependency manifest or lockfile."""
        name = path.name
        if name in _MANIFEST_FILENAMES:
            return True
        return name.startswith("requirements") and name.endswith(".txt")

    def scan_file(self, path: Path, context: ScanContext | None = None) -> list[RawFinding]:
        """Parse manifest file and emit RawFindings for known crypto packages."""
        if not self.supports_file(path):
            return []

        name = path.name
        loc = context.format_location(path) if context else path.as_posix()
        layer_digest = context.layer_digest if context else None

        packages: list[tuple[str, str, int | None]] = []  # (ecosystem, pkg_name, line)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []

        if name.startswith("requirements") and name.endswith(".txt"):
            packages.extend(self._parse_requirements_txt(text))
        elif name == "pyproject.toml":
            packages.extend(self._parse_pyproject(text))
        elif name == "uv.lock":
            packages.extend(self._parse_uv_lock(text))
        elif name == "package.json":
            packages.extend(self._parse_package_json(text))
        elif name == "package-lock.json":
            packages.extend(self._parse_package_lock(text))
        elif name == "go.mod":
            packages.extend(self._parse_go_mod(text))
        elif name == "Cargo.toml":
            packages.extend(self._parse_cargo_toml(text))
        elif name == "Cargo.lock":
            packages.extend(self._parse_cargo_lock(text))

        findings: list[RawFinding] = []
        for eco, pkg_name, line in packages:
            eco_rules = self._rules.package_rules.get(eco, {})
            rule = eco_rules.get(pkg_name.lower()) or eco_rules.get(_norm_pkg(pkg_name))
            if rule is None:
                continue
            for alg in rule.algorithms:
                findings.append(
                    RawFinding(
                        algorithm_hint=alg,
                        asset_type=AssetType.ALGORITHM,
                        occurrence=Occurrence(
                            location=loc,
                            line=line,
                            symbol=pkg_name,
                            layer_digest=layer_digest,
                            source_kind=SourceKind.DEPENDENCY_MANIFEST,
                            confidence=rule.confidence,
                            rule_id=f"pkg-{eco}-{pkg_name.lower()}",
                        ),
                    )
                )
        return findings

    def _parse_requirements_txt(self, text: str) -> list[tuple[str, str, int | None]]:
        out: list[tuple[str, str, int | None]] = []
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.split("#", 1)[0].strip()
            if not stripped or stripped.startswith("-"):
                continue
            m = _REQ_NAME_RE.match(stripped)
            if m:
                out.append(("python", m.group(1), idx))
        return out

    def _parse_pyproject(self, text: str) -> list[tuple[str, str, int | None]]:
        out: list[tuple[str, str, int | None]] = []
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return out

        deps: list[str] = []
        project = data.get("project", {})
        if isinstance(project, dict):
            deps.extend(str(d) for d in project.get("dependencies", []) if isinstance(d, str))
            opt = project.get("optional-dependencies", {})
            if isinstance(opt, dict):
                for group in opt.values():
                    if isinstance(group, list):
                        deps.extend(str(d) for d in group if isinstance(d, str))
        dep_groups = data.get("dependency-groups", {})
        if isinstance(dep_groups, dict):
            for group in dep_groups.values():
                if isinstance(group, list):
                    deps.extend(str(d) for d in group if isinstance(d, str))

        for dep in deps:
            m = _REQ_NAME_RE.match(dep.strip())
            if m:
                out.append(("python", m.group(1), None))
        return out

    def _parse_uv_lock(self, text: str) -> list[tuple[str, str, int | None]]:
        out: list[tuple[str, str, int | None]] = []
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return out
        for pkg in data.get("package", []):
            if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                out.append(("python", pkg["name"], None))
        return out

    def _parse_package_json(self, text: str) -> list[tuple[str, str, int | None]]:
        out: list[tuple[str, str, int | None]] = []
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return out
        if not isinstance(data, dict):
            return out
        for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            deps = data.get(key)
            if isinstance(deps, dict):
                for pkg_name in deps:
                    out.append(("javascript", str(pkg_name), None))
        return out

    def _parse_package_lock(self, text: str) -> list[tuple[str, str, int | None]]:
        out: list[tuple[str, str, int | None]] = []
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return out
        if not isinstance(data, dict):
            return out
        pkgs = data.get("packages")
        if isinstance(pkgs, dict):
            for pkg_path in pkgs:
                if "node_modules/" in pkg_path:
                    pkg_name = pkg_path.rsplit("node_modules/", 1)[-1]
                    out.append(("javascript", pkg_name, None))
        deps = data.get("dependencies")
        if isinstance(deps, dict):
            for pkg_name in deps:
                out.append(("javascript", str(pkg_name), None))
        return out

    def _parse_go_mod(self, text: str) -> list[tuple[str, str, int | None]]:
        out: list[tuple[str, str, int | None]] = []
        in_require = False
        for idx, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.split("//", 1)[0].strip()
            if not line:
                continue
            if line.startswith("require ("):
                in_require = True
                continue
            if in_require and line == ")":
                in_require = False
                continue
            if line.startswith("require "):
                mod = line[len("require ") :].strip().split()[0]
                out.append(("go", mod, idx))
            elif in_require:
                mod = line.split()[0]
                out.append(("go", mod, idx))
        return out

    def _parse_cargo_toml(self, text: str) -> list[tuple[str, str, int | None]]:
        out: list[tuple[str, str, int | None]] = []
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return out
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            deps = data.get(section)
            if isinstance(deps, dict):
                for name in deps:
                    out.append(("rust", str(name), None))
        return out

    def _parse_cargo_lock(self, text: str) -> list[tuple[str, str, int | None]]:
        out: list[tuple[str, str, int | None]] = []
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return out
        for pkg in data.get("package", []):
            if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                out.append(("rust", pkg["name"], None))
        return out
