"""Tests for dependency manifest and lockfile scanners."""

from __future__ import annotations

import json
from pathlib import Path

from cbom_scanner.catalog import AlgorithmCatalog
from cbom_scanner.rules_loader import load_rules
from cbom_scanner.scanners.manifests import ManifestScanner


def test_all_manifest_formats(tmp_path: Path) -> None:
    rules = load_rules()
    catalog = AlgorithmCatalog(rules.algorithms)
    scanner = ManifestScanner(rules)

    (tmp_path / "requirements.txt").write_text(
        "cryptography>=43.0\nbcrypt==4.1.0\n", encoding="utf-8"
    )
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["argon2-cffi>=23.1"]\n', encoding="utf-8"
    )
    (tmp_path / "package.json").write_text(
        json.dumps({"dependencies": {"tweetnacl": "^1.0.3", "crypto-js": "^4.2.0"}}),
        encoding="utf-8",
    )
    (tmp_path / "go.mod").write_text(
        "module example.com/app\n\nrequire (\n\tgithub.com/cloudflare/circl v1.3.7\n)\n",
        encoding="utf-8",
    )
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "demo"\n[dependencies]\nring = "0.17"\nml-kem = "0.2"\n',
        encoding="utf-8",
    )

    found: set[str] = set()
    for p in tmp_path.iterdir():
        assert scanner.supports_file(p)
        for f in scanner.scan_file(p):
            found.add(catalog.normalize_id(f))

    assert {"AES-256-GCM", "BCRYPT", "ARGON2ID", "ED25519", "MD5", "ML-KEM-768"}.issubset(found)
