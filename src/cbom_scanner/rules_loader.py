"""Loader for built-in and custom YAML rule packs, catalogs, and policies."""

from __future__ import annotations

from importlib import resources
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from cbom_scanner.models import Confidence, PolicyConfig


class SourceRule(BaseModel):
    """Rule definition for source AST matching."""

    id: str
    algorithm: str
    default_algorithm: str | None = None
    call_patterns: list[str] = Field(default_factory=list)
    arg_index: int | None = None
    arg_name: str | None = None
    key_size_arg: str | None = None
    key_size_pos: int | None = None
    prefix: str = ""
    confidence: Confidence = Confidence.HIGH


class PackageRule(BaseModel):
    """Dependency package to cryptographic algorithm mapping."""

    algorithms: list[str] = Field(default_factory=list)
    confidence: Confidence = Confidence.MEDIUM


class BinaryLibraryRule(BaseModel):
    """Dynamic library name match rule."""

    match: str
    algorithms: list[str] = Field(default_factory=list)
    confidence: Confidence = Confidence.MEDIUM


class BinarySymbolRule(BaseModel):
    """Imported/exported symbol match rule."""

    pattern: str
    algorithm: str
    confidence: Confidence = Confidence.HIGH


class BinaryOidRule(BaseModel):
    """ASN.1 DER OID byte signature rule."""

    oid: str
    der_hex: str
    algorithm: str


class BinaryConstantRule(BaseModel):
    """Stripped-binary cryptographic constant signature."""

    id: str
    description: str
    algorithm: str
    hex: str
    confidence: Confidence = Confidence.MEDIUM


class BinarySignatures(BaseModel):
    """All binary detection signatures."""

    libraries: list[BinaryLibraryRule] = Field(default_factory=list)
    symbols: list[BinarySymbolRule] = Field(default_factory=list)
    oids: list[BinaryOidRule] = Field(default_factory=list)
    byte_constants: list[BinaryConstantRule] = Field(default_factory=list)


class RuleBundle(BaseModel):
    """Complete loaded rule bundle."""

    algorithms: dict[str, dict[str, Any]] = Field(default_factory=dict)
    source_rules: dict[str, list[SourceRule]] = Field(default_factory=dict)
    package_rules: dict[str, dict[str, PackageRule]] = Field(default_factory=dict)
    binary_signatures: BinarySignatures = Field(default_factory=BinarySignatures)
    policies: dict[str, PolicyConfig] = Field(default_factory=dict)


def _read_yaml(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return {}
    return data


def get_builtin_rules_dir() -> Path:
    """Return filesystem path to bundled rules directory."""
    return Path(str(resources.files("cbom_scanner").joinpath("rules")))


def get_builtin_schemas_dir() -> Path:
    """Return filesystem path to bundled JSON schemas directory."""
    return Path(str(resources.files("cbom_scanner").joinpath("schemas")))


def load_rules(custom_rules_dir: Path | None = None) -> RuleBundle:
    """Load built-in rule packs and optionally merge custom rules from disk."""
    bundle = RuleBundle()
    dirs = [get_builtin_rules_dir()]
    if custom_rules_dir is not None:
        if not custom_rules_dir.exists():
            raise FileNotFoundError(f"Custom rules directory not found: {custom_rules_dir}")
        dirs.append(custom_rules_dir)

    for base_dir in dirs:
        if not base_dir.exists():
            continue

        catalog_path = base_dir / "catalog" / "algorithms.yaml"
        if catalog_path.exists():
            data = _read_yaml(catalog_path)
            algos = data.get("algorithms") or {}
            if isinstance(algos, dict):
                bundle.algorithms.update(algos)

        source_dir = base_dir / "source"
        if source_dir.is_dir():
            for yaml_file in sorted(source_dir.glob("*.yaml")):
                lang = yaml_file.stem
                data = _read_yaml(yaml_file)
                raw_rules = data.get("rules") or []
                if not isinstance(raw_rules, list):
                    continue
                parsed = [SourceRule.model_validate(item) for item in raw_rules]
                existing = {r.id: r for r in bundle.source_rules.get(lang, [])}
                for item in parsed:
                    existing[item.id] = item
                bundle.source_rules[lang] = list(existing.values())

        pkg_path = base_dir / "dependencies" / "packages.yaml"
        if pkg_path.exists():
            data = _read_yaml(pkg_path)
            pkgs = data.get("packages", {})
            if isinstance(pkgs, dict):
                for eco, mapping in pkgs.items():
                    if not isinstance(mapping, dict):
                        continue
                    eco_map = bundle.package_rules.setdefault(eco, {})
                    for pkg_name, pkg_data in mapping.items():
                        eco_map[pkg_name.lower()] = PackageRule.model_validate(pkg_data)

        bin_path = base_dir / "binary" / "signatures.yaml"
        if bin_path.exists():
            data = _read_yaml(bin_path)
            sigs = BinarySignatures.model_validate(data)
            bundle.binary_signatures.libraries.extend(sigs.libraries)
            bundle.binary_signatures.symbols.extend(sigs.symbols)
            bundle.binary_signatures.oids.extend(sigs.oids)
            bundle.binary_signatures.byte_constants.extend(sigs.byte_constants)

        policies_dir = base_dir / "policies"
        if policies_dir.is_dir():
            for yaml_file in sorted(policies_dir.glob("*.yaml")):
                data = _read_yaml(yaml_file)
                if data:
                    policy = PolicyConfig.model_validate(data)
                    bundle.policies[policy.name] = policy

    return bundle
