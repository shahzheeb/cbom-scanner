"""Tests for policy evaluation, CBOM diffing, and Typer CLI commands."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cbom_scanner.cli import app
from cbom_scanner.exporters.cyclonedx import to_cyclonedx_dict
from cbom_scanner.models import (
    AssetType,
    Confidence,
    CryptoAsset,
    Occurrence,
    PolicyConfig,
    PolicyRule,
    PolicyRuleMatch,
    PolicySeverity,
    Primitive,
    RiskLevel,
    SourceKind,
)
from cbom_scanner.orchestrator import ScanOrchestrator
from cbom_scanner.policy import (
    assets_from_cyclonedx_dict,
    diff_cboms,
    evaluate_policy,
    resolve_policy,
)
from cbom_scanner.rules_loader import load_rules

runner = CliRunner()


def test_policy_matchers_roundtrip_and_diff(tmp_path: Path) -> None:
    rules = load_rules()
    with pytest.raises(ValueError, match="Unknown policy"):
        resolve_policy("does-not-exist", rules)

    custom_pol_path = tmp_path / "custom_policy.yaml"
    custom_pol_path.write_text(
        "name: custom\n"
        "rules:\n"
        "  - id: only-high-aes\n"
        "    description: Flag low-bit AES\n"
        "    severity: warn\n"
        "    match:\n"
        "      algorithms: ['AES-128-GCM']\n"
        "      primitives: ['ae']\n"
        "      min_confidence: high\n"
        "      max_nist_quantum_level: 1\n",
        encoding="utf-8",
    )
    pol = resolve_policy(str(custom_pol_path), rules)
    assert isinstance(pol, PolicyConfig)

    assets = [
        CryptoAsset(
            bom_ref="ref-aes",
            canonical_id="AES-128-GCM",
            name="AES-128-GCM",
            asset_type=AssetType.ALGORITHM,
            primitive=Primitive.AE,
            classical_security_level=128,
            nist_quantum_security_level=1,
            risk_level=RiskLevel.QUANTUM_SAFE,
            confidence=Confidence.HIGH,
            occurrences=[
                Occurrence(
                    location="app.py",
                    line=1,
                    source_kind=SourceKind.SOURCE_AST,
                    confidence=Confidence.HIGH,
                )
            ],
        ),
        CryptoAsset(
            bom_ref="ref-low",
            canonical_id="MD5",
            name="MD5",
            asset_type=AssetType.ALGORITHM,
            primitive=Primitive.HASH,
            classical_security_level=0,
            nist_quantum_security_level=0,
            risk_level=RiskLevel.BROKEN,
            confidence=Confidence.LOW,
        ),
    ]
    ev = evaluate_policy(assets, pol, fail_on_levels=[RiskLevel.BROKEN])
    assert not ev.passed
    assert ev.warn_count == 1
    assert ev.fail_count == 1

    # Strict policy does NOT double-warn RSA-2048 under min-128-bit-security
    strict_pol = resolve_policy("strict", rules)
    rsa_only = [
        CryptoAsset(
            bom_ref="ref-rsa",
            canonical_id="RSA-2048",
            name="RSA-2048",
            asset_type=AssetType.ALGORITHM,
            primitive=Primitive.PKE,
            classical_security_level=112,
            nist_quantum_security_level=0,
            risk_level=RiskLevel.QUANTUM_VULNERABLE,
            confidence=Confidence.HIGH,
        )
    ]
    strict_ev = evaluate_policy(rsa_only, strict_pol)
    assert len(strict_ev.violations) == 1
    assert strict_ev.violations[0].rule_id == "warn-quantum-vulnerable"

    # Round-trip check parity between scan --policy strict and check --policy strict
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "nginx.conf").write_text("ssl_protocols TLSv1.0 TLSv1.2;\n", encoding="utf-8")
    scan_res = ScanOrchestrator().scan(str(proj))
    scan_ev = evaluate_policy(scan_res.assets, strict_pol)
    bom_dict = to_cyclonedx_dict(scan_res)
    reconstructed = assets_from_cyclonedx_dict(bom_dict)
    check_ev = evaluate_policy(reconstructed, strict_pol)
    assert len(scan_ev.violations) == len(check_ev.violations)
    assert {v.rule_id for v in scan_ev.violations} == {v.rule_id for v in check_ev.violations}

    # diff_cboms detects moved occurrence & confidence change
    bom_moved = json.loads(json.dumps(bom_dict))
    bom_moved["components"][0]["evidence"]["occurrences"][0]["location"] = "other.conf"
    moved_diff = diff_cboms(bom_dict, bom_moved)
    assert len(moved_diff["changed"]) == 1

    # Unused min_confidence skip branch
    rule_hi = PolicyRule(
        id="hi",
        description="hi",
        severity=PolicySeverity.INFO,
        match=PolicyRuleMatch(risk_levels=[RiskLevel.BROKEN], min_confidence=Confidence.HIGH),
    )
    assert evaluate_policy([assets[1]], PolicyConfig(name="p", rules=[rule_hi])).info_count == 0


def test_cli_all_commands_formats_and_error_paths(tmp_path: Path) -> None:
    v1_dir = tmp_path / "v1"
    v1_dir.mkdir()
    (v1_dir / "legacy.py").write_text("import hashlib\nhashlib.md5(b'a')\n", encoding="utf-8")
    (v1_dir / "skip.py").write_text("import hashlib\nhashlib.sha1(b'b')\n", encoding="utf-8")

    v2_dir = tmp_path / "v2"
    v2_dir.mkdir()
    (v2_dir / "modern.py").write_text(
        "import hashlib, oqs\nhashlib.sha256(b'a')\noqs.KeyEncapsulation('ML-KEM-768')\n",
        encoding="utf-8",
    )

    assert runner.invoke(app, ["version"]).exit_code == 0

    cbom_v1 = tmp_path / "cbom_v1.json"
    cbom_v2 = tmp_path / "cbom_v2.json"

    res1 = runner.invoke(
        app,
        [
            "scan",
            str(v1_dir),
            "--exclude",
            "skip.py",
            "--policy",
            "baseline",
            "--output",
            str(cbom_v1),
        ],
    )
    assert res1.exit_code == 2
    assert "SHA-1" not in cbom_v1.read_text(encoding="utf-8")

    assert runner.invoke(app, ["validate", str(cbom_v1)]).exit_code == 0
    assert runner.invoke(app, ["check", str(cbom_v1), "--policy", "baseline"]).exit_code == 2

    res2 = runner.invoke(
        app, ["scan", str(v2_dir), "--policy", "pqc-ready", "--output", str(cbom_v2)]
    )
    assert res2.exit_code == 0
    assert runner.invoke(app, ["check", str(cbom_v2), "--policy", "pqc-ready"]).exit_code == 0

    # Table, SARIF, and Markdown scan outputs
    tbl_out = tmp_path / "table.txt"
    assert (
        runner.invoke(
            app, ["scan", str(v2_dir), "--format", "table", "--output", str(tbl_out)]
        ).exit_code
        == 0
    )
    assert "ML-KEM-768" in tbl_out.read_text(encoding="utf-8")

    sarif_res = runner.invoke(app, ["scan", str(v2_dir), "--format", "sarif"])
    assert sarif_res.exit_code == 0
    assert '"version": "2.1.0"' in sarif_res.stdout

    md_res = runner.invoke(app, ["scan", str(v2_dir), "--format", "markdown"])
    assert md_res.exit_code == 0
    assert "# CBOM Report:" in md_res.stdout

    # Diff in JSON, Markdown, and Table formats
    diff_res = runner.invoke(app, ["diff", str(cbom_v1), str(cbom_v2), "--format", "json"])
    assert diff_res.exit_code == 0
    diff_json = json.loads(diff_res.stdout)
    assert {"SHA-256", "ML-KEM-768"}.issubset({i["canonical_id"] for i in diff_json["added"]})
    assert "MD5" in {i["canonical_id"] for i in diff_json["removed"]}

    assert (
        runner.invoke(app, ["diff", str(cbom_v1), str(cbom_v2), "--format", "markdown"]).exit_code
        == 0
    )
    assert (
        runner.invoke(app, ["diff", str(cbom_v1), str(cbom_v2), "--format", "table"]).exit_code == 0
    )

    # Error handling paths (all exit cleanly with code 1, no unhandled tracebacks)
    assert runner.invoke(app, ["scan", "./nonexistent_dir_xyz"]).exit_code == 1
    assert (
        runner.invoke(app, ["scan", str(v2_dir), "--rules-dir", str(tmp_path / "nope")]).exit_code
        == 1
    )
    assert runner.invoke(app, ["scan", str(v2_dir), "--policy", "bad_pol"]).exit_code == 1
    assert runner.invoke(app, ["check", str(tmp_path / "missing.json")]).exit_code == 1
    assert runner.invoke(app, ["validate", str(tmp_path / "missing.json")]).exit_code == 1
    assert runner.invoke(app, ["diff", str(tmp_path / "missing.json"), str(cbom_v2)]).exit_code == 1

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    assert runner.invoke(app, ["validate", str(bad_json)]).exit_code == 1

    bad_cbom = tmp_path / "bad_cbom.json"
    bad_cbom.write_text('{"bomFormat": "Bad", "specVersion": "1.6"}', encoding="utf-8")
    assert runner.invoke(app, ["validate", str(bad_cbom)]).exit_code == 1

    assert runner.invoke(app, ["rules", "list"]).exit_code == 0
    assert runner.invoke(app, ["rules", "policies"]).exit_code == 0
