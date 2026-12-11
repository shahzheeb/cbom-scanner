"""Tests for policy evaluation, CBOM diffing, and Typer CLI commands."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from cbom_scanner.cli import app
from cbom_scanner.policy import diff_cboms

runner = CliRunner()


def test_cli_scan_validate_check_diff_and_rules(tmp_path: Path) -> None:
    v1_dir = tmp_path / "v1"
    v1_dir.mkdir()
    (v1_dir / "legacy.py").write_text(
        "import hashlib\nhashlib.md5(b'a')\n",
        encoding="utf-8",
    )

    v2_dir = tmp_path / "v2"
    v2_dir.mkdir()
    (v2_dir / "modern.py").write_text(
        "import hashlib, oqs\nhashlib.sha256(b'a')\noqs.KeyEncapsulation('ML-KEM-768')\n",
        encoding="utf-8",
    )

    cbom_v1 = tmp_path / "cbom_v1.json"
    cbom_v2 = tmp_path / "cbom_v2.json"

    # Scan v1 with baseline policy -> fails with exit code 2 due to MD5
    res1 = runner.invoke(
        app, ["scan", str(v1_dir), "--policy", "baseline", "--output", str(cbom_v1)]
    )
    assert res1.exit_code == 2
    assert cbom_v1.is_file()

    # Validate v1 CBOM
    val1 = runner.invoke(app, ["validate", str(cbom_v1)])
    assert val1.exit_code == 0

    # Check v1 CBOM with baseline policy -> exit code 2
    chk1 = runner.invoke(app, ["check", str(cbom_v1), "--policy", "baseline"])
    assert chk1.exit_code == 2

    # Scan v2 with pqc-ready policy -> passes (SHA-256 + ML-KEM-768 are quantum_safe)
    res2 = runner.invoke(
        app, ["scan", str(v2_dir), "--policy", "pqc-ready", "--output", str(cbom_v2)]
    )
    assert res2.exit_code == 0

    # Diff v1 -> v2
    diff_res = runner.invoke(app, ["diff", str(cbom_v1), str(cbom_v2), "--format", "json"])
    assert diff_res.exit_code == 0
    diff_json = json.loads(diff_res.stdout)
    added_ids = {item["canonical_id"] for item in diff_json["added"]}
    removed_ids = {item["canonical_id"] for item in diff_json["removed"]}
    assert {"SHA-256", "ML-KEM-768"}.issubset(added_ids)
    assert "MD5" in removed_ids

    # Direct diff function check
    direct = diff_cboms(
        json.loads(cbom_v1.read_text(encoding="utf-8")),
        json.loads(cbom_v2.read_text(encoding="utf-8")),
    )
    assert len(direct["added"]) >= 2

    # Rules subcommands
    rules_res = runner.invoke(app, ["rules", "list"])
    assert rules_res.exit_code == 0
    pol_res = runner.invoke(app, ["rules", "policies"])
    assert pol_res.exit_code == 0
