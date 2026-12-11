"""Dependency manifest and lockfile scanner for Python, JS/TS, Go, and Rust."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

from cbom_scanner.models import AssetType, Occurrence, RawFinding, SourceKind
from cbom_scanner.rules_loader import PackageRule, RuleBundle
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
_EGG_NAME_RE = re.compile(r"[#&]egg=([A-Za-z0-9_.\-]+)")
_GO_MAJOR_SUFFIX_RE = re.compile(r"/v\d+$")


def _norm_pkg(name: str) -> str:
    return re.sub(r"[_.]+", "-", name.strip().lower())


def _lookup_package_rule(eco: str, pkg_name: str, rules: RuleBundle) -> PackageRule | None:
    eco_rules = rules.package_rules.get(eco, {})
    lowered = pkg_name.lower()
    rule = eco_rules.get(lowered) or eco_rules.get(_norm_pkg(pkg_name))
    if rule is None and eco == "go":
        stripped = _GO_MAJOR_SUFFIX_RE.sub("", lowered)
        rule = eco_rules.get(stripped)
    return rule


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

        packages: list[tuple[str, str, int | None, dict[str, str]]] = []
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
        for eco, pkg_name, line, meta in packages:
            rule = _lookup_package_rule(eco, pkg_name, self._rules)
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
                        metadata=meta,
                    )
                )
        return findings

    def _parse_requirements_txt(
        self, text: str
    ) -> list[tuple[str, str, int | None, dict[str, str]]]:
        out: list[tuple[str, str, int | None, dict[str, str]]] = []
        raw_lines = text.splitlines()
        buf = ""
        start_idx = 1
        for idx, raw_line in enumerate(raw_lines, start=1):
            if not buf:
                start_idx = idx
            stripped_cont = raw_line.rstrip()
            if stripped_cont.endswith("\\"):
                buf += stripped_cont[:-1] + " "
                continue
            full_line = (buf + raw_line).strip()
            buf = ""

            stripped = full_line.split("#", 1)[0].strip()
            if not stripped or stripped.startswith("-"):
                egg_m = _EGG_NAME_RE.search(full_line)
                if egg_m:
                    out.append(("python", egg_m.group(1), start_idx, {"scope": "direct"}))
                continue
            egg_m = _EGG_NAME_RE.search(full_line)
            if "://" in stripped and egg_m:
                out.append(("python", egg_m.group(1), start_idx, {"scope": "direct"}))
                continue
            m = _REQ_NAME_RE.match(stripped)
            if m:
                out.append(("python", m.group(1), start_idx, {"scope": "direct"}))
        return out

    def _parse_pyproject(self, text: str) -> list[tuple[str, str, int | None, dict[str, str]]]:
        out: list[tuple[str, str, int | None, dict[str, str]]] = []
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return out

        deps: list[tuple[str, str]] = []
        project = data.get("project", {})
        if isinstance(project, dict):
            deps.extend(
                (str(d), "direct") for d in project.get("dependencies", []) if isinstance(d, str)
            )
            opt = project.get("optional-dependencies", {})
            if isinstance(opt, dict):
                for group in opt.values():
                    if isinstance(group, list):
                        deps.extend((str(d), "optional") for d in group if isinstance(d, str))
        dep_groups = data.get("dependency-groups", {})
        if isinstance(dep_groups, dict):
            for group in dep_groups.values():
                if isinstance(group, list):
                    deps.extend((str(d), "dev") for d in group if isinstance(d, str))

        for dep, scope in deps:
            m = _REQ_NAME_RE.match(dep.strip())
            if m:
                out.append(("python", m.group(1), None, {"scope": scope}))

        # Poetry dependencies
        poetry = data.get("tool", {}).get("poetry", {})
        if isinstance(poetry, dict):
            p_deps = poetry.get("dependencies", {})
            if isinstance(p_deps, dict):
                for pkg in p_deps:
                    if str(pkg).lower() != "python":
                        out.append(("python", str(pkg), None, {"scope": "direct"}))
            p_groups = poetry.get("group", {})
            if isinstance(p_groups, dict):
                for g_name, g_data in p_groups.items():
                    if isinstance(g_data, dict) and isinstance(g_data.get("dependencies"), dict):
                        for pkg in g_data["dependencies"]:
                            out.append(("python", str(pkg), None, {"scope": str(g_name)}))
        return out

    def _parse_uv_lock(self, text: str) -> list[tuple[str, str, int | None, dict[str, str]]]:
        out: list[tuple[str, str, int | None, dict[str, str]]] = []
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return out
        for pkg in data.get("package", []):
            if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                ver = str(pkg.get("version", ""))
                meta = {"scope": "locked", **({"version": ver} if ver else {})}
                out.append(("python", pkg["name"], None, meta))
        return out

    def _parse_package_json(self, text: str) -> list[tuple[str, str, int | None, dict[str, str]]]:
        out: list[tuple[str, str, int | None, dict[str, str]]] = []
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return out
        if not isinstance(data, dict):
            return out
        scope_map = {
            "dependencies": "direct",
            "devDependencies": "dev",
            "peerDependencies": "peer",
            "optionalDependencies": "optional",
        }
        for key, scope in scope_map.items():
            deps = data.get(key)
            if isinstance(deps, dict):
                for pkg_name, ver in deps.items():
                    out.append(
                        (
                            "javascript",
                            str(pkg_name),
                            None,
                            {"scope": scope, "version": str(ver)},
                        )
                    )
        return out

    def _parse_package_lock(self, text: str) -> list[tuple[str, str, int | None, dict[str, str]]]:
        out: list[tuple[str, str, int | None, dict[str, str]]] = []
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return out
        if not isinstance(data, dict):
            return out
        pkgs = data.get("packages")
        if isinstance(pkgs, dict):
            for pkg_path, pkg_info in pkgs.items():
                if "node_modules/" in pkg_path:
                    pkg_name = pkg_path.rsplit("node_modules/", 1)[-1]
                    ver = str(pkg_info.get("version", "")) if isinstance(pkg_info, dict) else ""
                    meta = {"scope": "locked", **({"version": ver} if ver else {})}
                    out.append(("javascript", pkg_name, None, meta))

        def _walk_v1_deps(deps_dict: Any) -> None:
            if not isinstance(deps_dict, dict):
                return
            for pkg_name, info in deps_dict.items():
                ver = str(info.get("version", "")) if isinstance(info, dict) else ""
                meta = {"scope": "locked", **({"version": ver} if ver else {})}
                out.append(("javascript", str(pkg_name), None, meta))
                if isinstance(info, dict) and isinstance(info.get("dependencies"), dict):
                    _walk_v1_deps(info["dependencies"])

        _walk_v1_deps(data.get("dependencies"))
        return out

    def _parse_go_mod(self, text: str) -> list[tuple[str, str, int | None, dict[str, str]]]:
        out: list[tuple[str, str, int | None, dict[str, str]]] = []
        in_require = False
        for idx, raw_line in enumerate(text.splitlines(), start=1):
            code, _, comment = raw_line.partition("//")
            line = code.strip()
            if not line:
                continue
            scope = "transitive" if "indirect" in comment.lower() else "direct"
            if re.match(r"^require\s*\($", line):
                in_require = True
                continue
            if in_require and line == ")":
                in_require = False
                continue
            if line.startswith("require "):
                parts = line[len("require ") :].strip().split()
                if parts:
                    mod = parts[0].strip('"`')
                    ver = parts[1] if len(parts) > 1 else ""
                    meta = {"scope": scope, **({"version": ver} if ver else {})}
                    out.append(("go", mod, idx, meta))
            elif in_require:
                parts = line.split()
                if parts:
                    mod = parts[0].strip('"`')
                    ver = parts[1] if len(parts) > 1 else ""
                    meta = {"scope": scope, **({"version": ver} if ver else {})}
                    out.append(("go", mod, idx, meta))
        return out

    def _parse_cargo_toml(self, text: str) -> list[tuple[str, str, int | None, dict[str, str]]]:
        out: list[tuple[str, str, int | None, dict[str, str]]] = []
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return out

        def _collect(deps: Any, scope: str) -> None:
            if not isinstance(deps, dict):
                return
            for alias_name, spec in deps.items():
                pkg_name = str(alias_name)
                ver = ""
                if isinstance(spec, dict):
                    if isinstance(spec.get("package"), str):
                        pkg_name = spec["package"]
                    if isinstance(spec.get("version"), str):
                        ver = spec["version"]
                elif isinstance(spec, str):
                    ver = spec
                meta = {"scope": scope, **({"version": ver} if ver else {})}
                out.append(("rust", pkg_name, None, meta))

        for section, scope in (
            ("dependencies", "direct"),
            ("dev-dependencies", "dev"),
            ("build-dependencies", "build"),
        ):
            _collect(data.get(section), scope)

        ws = data.get("workspace")
        if isinstance(ws, dict):
            _collect(ws.get("dependencies"), "workspace")

        targets = data.get("target")
        if isinstance(targets, dict):
            for t_spec in targets.values():
                if isinstance(t_spec, dict):
                    _collect(t_spec.get("dependencies"), "target")
        return out

    def _parse_cargo_lock(self, text: str) -> list[tuple[str, str, int | None, dict[str, str]]]:
        out: list[tuple[str, str, int | None, dict[str, str]]] = []
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return out
        for pkg in data.get("package", []):
            if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                ver = str(pkg.get("version", ""))
                meta = {"scope": "locked", **({"version": ver} if ver else {})}
                out.append(("rust", pkg["name"], None, meta))
        return out
