"""End-to-end tests validating CycloneDX 1.6, SARIF, Markdown, Terminal, and sample_output."""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from rich.console import Console

from cbom_scanner.exporters.cyclonedx import to_cyclonedx_dict, validate_cyclonedx_cbom
from cbom_scanner.exporters.markdown import diff_to_markdown, to_markdown
from cbom_scanner.exporters.sarif import to_sarif_dict
from cbom_scanner.exporters.terminal import (
    render_diff_table,
    render_policy_evaluation,
    render_scan_table,
)
from cbom_scanner.models import (
    AssetType,
    Confidence,
    CryptoAsset,
    Occurrence,
    PolicyEvaluation,
    PolicySeverity,
    PolicyViolation,
    RiskLevel,
    ScanResult,
    SourceKind,
)
from cbom_scanner.orchestrator import ScanOrchestrator


def _make_rsa_cert_pem() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "demo|prod.example.com")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def test_polyglot_repo_cyclonedx_1_6_schema_sarif_markdown_and_terminal(tmp_path: Path) -> None:
    api_dir = tmp_path / "api" / "[id]"
    api_dir.mkdir(parents=True)
    (api_dir / "app.py").write_text(
        "import hashlib\n"
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        "def f():\n"
        "    return hashlib.sha256(b'x'), AESGCM(b'0'*32)\n",
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("cryptography>=43.0\n", encoding="utf-8")
    (tmp_path / "server.pem").write_bytes(_make_rsa_cert_pem())
    (tmp_path / "nginx.conf").write_text("ssl_protocols TLSv1.2 TLSv1.3;\n", encoding="utf-8")

    orchestrator = ScanOrchestrator()
    result = orchestrator.scan(str(tmp_path))

    bom = to_cyclonedx_dict(result)
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.6"
    assert validate_cyclonedx_cbom(bom) == []

    # Verify deduplication across app.py (AST) + requirements.txt (manifest) for SHA-256
    sha256_comps = [c for c in bom["components"] if c["name"] == "SHA-256"]
    assert len(sha256_comps) == 1
    assert len(sha256_comps[0]["evidence"]["occurrences"]) >= 2

    sarif = to_sarif_dict(result)
    assert sarif["version"] == "2.1.0"
    driver_rules = sarif["runs"][0]["tool"]["driver"]["rules"]
    assert any(r["id"] == "cbom/x509-certificate" for r in driver_rules)
    assert any("partialFingerprints" in res for res in sarif["runs"][0]["results"])

    # Verify Rich markup escaping on [id] path and Markdown pipe escaping on CN=demo|prod
    peval = PolicyEvaluation(
        policy_name="baseline",
        passed=False,
        fail_count=1,
        warn_count=0,
        info_count=1,
        violations=[
            PolicyViolation(
                rule_id="test-rule",
                severity=PolicySeverity.FAIL,
                description="Found [bad] | pipe",
                asset_bom_ref="ref-1",
                asset_name="CN=demo|prod.example.com",
                risk_level=RiskLevel.BROKEN,
                occurrence_count=1,
            )
        ],
    )
    md = to_markdown(result, policy_eval=peval)
    assert "CN=demo\\|prod.example.com" in md
    assert "Info: 1" in md
    assert "Unknown: 0" in md

    buf = io.StringIO()
    term_console = Console(file=buf, width=140, no_color=True, highlight=False)
    render_scan_table(result, term_console, policy_eval=peval)
    rendered = buf.getvalue()
    assert "unknown=0" in rendered
    assert "Policy 'baseline': FAILED" in rendered

    diff_md = diff_to_markdown(
        {
            "added": [{"name": "ML-KEM-768", "risk_level": "quantum_safe", "occurrences": 1}],
            "removed": [{"name": "MD5", "risk_level": "broken", "occurrences": 2}],
            "changed": [
                {
                    "name": "SHA-256",
                    "old_risk": "quantum_safe",
                    "new_risk": "quantum_safe",
                    "old_occurrences": 1,
                    "new_occurrences": 3,
                }
            ],
        }
    )
    assert "## Added Assets" in diff_md
    assert "## Changed Assets" in diff_md

    dbuf = io.StringIO()
    render_diff_table(
        {
            "added": [{"name": "ML-KEM-768", "risk_level": "quantum_safe", "occurrences": 1}],
            "removed": [{"name": "MD5", "risk_level": "broken", "occurrences": 2}],
            "changed": [],
        },
        Console(file=dbuf, no_color=True),
    )
    assert "ML-KEM-768" in dbuf.getvalue()


def test_markdown_truncates_over_25_occurrences_and_sarif_byte_offset() -> None:
    occs = [
        Occurrence(
            location=f"src/f{i}.py",
            line=i + 1 if i > 0 else None,
            offset=0x100 if i == 0 else None,
            source_kind=SourceKind.BINARY_CONSTANT if i == 0 else SourceKind.SOURCE_AST,
            confidence=Confidence.MEDIUM,
            snippet="AES_SBOX" if i == 0 else None,
        )
        for i in range(27)
    ]
    res = ScanResult(
        target="ghcr.io/org/app:v1.0.0",
        target_type="container_image",
        assets=[
            CryptoAsset(
                bom_ref="crypto/algorithm/aes-1",
                canonical_id="AES",
                name="AES",
                asset_type=AssetType.ALGORITHM,
                mode="GCM",
                padding="PSS",
                occurrences=occs,
            )
        ],
        errors=["sample error [0]"],
        stats={"unknown": 1},
    )
    bom = to_cyclonedx_dict(res)
    assert bom["metadata"]["component"]["name"] == "ghcr.io/org/app:v1.0.0"
    assert validate_cyclonedx_cbom(bom) == []

    sarif = to_sarif_dict(res)
    first_reg = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
    assert first_reg["byteOffset"] == 0x100
    assert first_reg["snippet"]["text"] == "AES_SBOX"

    md = to_markdown(res)
    assert "and 2 more occurrences" in md
    assert "## Scan Errors" in md

    pbuf = io.StringIO()
    render_policy_evaluation(
        PolicyEvaluation(policy_name="baseline", passed=True),
        Console(file=pbuf, no_color=True),
    )
    assert "PASSED" in pbuf.getvalue()


def test_validate_cyclonedx_rejects_invalid_and_validates_sample_output() -> None:
    invalid_bom = {
        "bomFormat": "NotCycloneDX",
        "specVersion": "1.6",
        "components": "invalid-string",
    }
    errs = validate_cyclonedx_cbom(invalid_bom)
    assert len(errs) >= 1

    sample_path = Path(__file__).resolve().parent.parent / "sample_output" / "student-api-cbom.json"
    sample_bom = json.loads(sample_path.read_text(encoding="utf-8"))
    assert validate_cyclonedx_cbom(sample_bom) == []
    proto_names = {
        c["name"]
        for c in sample_bom["components"]
        if c["cryptoProperties"]["assetType"] == "protocol"
    }
    assert {"TLS 1.2", "TLS 1.3"}.issubset(proto_names)
    first_ctx = sample_bom["components"][0]["evidence"]["occurrences"][0]["additionalContext"]
    assert "layer=sha256:" in first_ctx
