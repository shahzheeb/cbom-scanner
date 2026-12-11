"""Tests for dependency manifest and lockfile scanners."""

from __future__ import annotations

import json
from pathlib import Path

from cbom_scanner.catalog import AlgorithmCatalog
from cbom_scanner.rules_loader import load_rules
from cbom_scanner.scanners.manifests import ManifestScanner


def _scan_ids(scanner: ManifestScanner, catalog: AlgorithmCatalog, path: Path) -> set[str]:
    return {catalog.normalize_id(f) for f in scanner.scan_file(path)}


def test_manifest_and_lockfile_formats_per_file(tmp_path: Path) -> None:
    rules = load_rules()
    catalog = AlgorithmCatalog(rules.algorithms)
    scanner = ManifestScanner(rules)

    req = tmp_path / "requirements-dev.txt"
    req.write_text(
        "-r base.txt\n"
        "cryptography>=43.0 \\\n  --hash=sha256:abc\n"
        "argon2_cffi==23.1.0\n"
        "git+https://example.com/repo.git#egg=bcrypt\n",
        encoding="utf-8",
    )
    req_findings = scanner.scan_file(req)
    assert {catalog.normalize_id(f) for f in req_findings} >= {
        "AES-256-GCM",
        "ARGON2ID",
        "BCRYPT",
    }
    assert all(f.occurrence.line is not None for f in req_findings)

    pyproj = tmp_path / "pyproject.toml"
    pyproj.write_text(
        '[project]\nname = "demo"\ndependencies = ["pynacl"]\n'
        '[tool.poetry.dependencies]\npython = "^3.11"\nliboqs-python = "^0.10"\n',
        encoding="utf-8",
    )
    assert {"X25519", "ML-KEM-768"}.issubset(_scan_ids(scanner, catalog, pyproj))

    uv_lock = tmp_path / "uv.lock"
    uv_lock.write_text(
        'version = 1\n[[package]]\nname = "bcrypt"\nversion = "4.2.0"\n',
        encoding="utf-8",
    )
    assert _scan_ids(scanner, catalog, uv_lock) == {"BCRYPT"}

    pkg_json = tmp_path / "package.json"
    pkg_json.write_text(
        json.dumps({"devDependencies": {"tweetnacl": "^1.0.3"}}),
        encoding="utf-8",
    )
    assert _scan_ids(scanner, catalog, pkg_json) == {"ED25519", "X25519"}

    pkg_lock = tmp_path / "package-lock.json"
    pkg_lock.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/@noble/hashes": {"version": "1.4.0"},
                },
                "dependencies": {
                    "top": {
                        "version": "1.0.0",
                        "dependencies": {"crypto-js": {"version": "4.2.0"}},
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    assert {"SHA-256", "BLAKE3", "MD5"}.issubset(_scan_ids(scanner, catalog, pkg_lock))

    go_mod = tmp_path / "go.mod"
    go_mod.write_text(
        "module example.com/app\n\n"
        "require(\n"
        "\tgithub.com/golang-jwt/jwt/v5 v5.2.0 // indirect\n"
        ")\n"
        "require github.com/cloudflare/circl v1.3.7\n",
        encoding="utf-8",
    )
    assert {"HMAC-SHA256", "ML-KEM-768"}.issubset(_scan_ids(scanner, catalog, go_mod))

    cargo_toml = tmp_path / "Cargo.toml"
    cargo_toml.write_text(
        '[package]\nname = "demo"\n'
        '[workspace.dependencies]\nmy_aes = { package = "aes-gcm", version = "0.10" }\n'
        '[dev-dependencies]\nblake3 = "1.5"\n',
        encoding="utf-8",
    )
    assert _scan_ids(scanner, catalog, cargo_toml) == {"AES-256-GCM", "BLAKE3"}

    cargo_lock = tmp_path / "Cargo.lock"
    cargo_lock.write_text(
        '[[package]]\nname = "ed25519-dalek"\nversion = "2.1.1"\n',
        encoding="utf-8",
    )
    assert _scan_ids(scanner, catalog, cargo_lock) == {"ED25519"}


def test_manifest_malformed_and_unsupported(tmp_path: Path) -> None:
    rules = load_rules()
    scanner = ManifestScanner(rules)

    bad_toml = tmp_path / "Cargo.toml"
    bad_toml.write_text("not = [valid", encoding="utf-8")
    assert scanner.scan_file(bad_toml) == []

    bad_json = tmp_path / "package.json"
    bad_json.write_text("{broken", encoding="utf-8")
    assert scanner.scan_file(bad_json) == []

    other = tmp_path / "notes.txt"
    other.write_text("cryptography", encoding="utf-8")
    assert not scanner.supports_file(other)
    assert scanner.scan_file(other) == []
