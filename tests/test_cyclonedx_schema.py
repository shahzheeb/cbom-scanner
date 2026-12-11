"""End-to-end tests validating CycloneDX 1.6 schema compliance, SARIF, and Markdown."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from cbom_scanner.exporters.cyclonedx import to_cyclonedx_dict, validate_cyclonedx_cbom
from cbom_scanner.exporters.markdown import to_markdown
from cbom_scanner.exporters.sarif import to_sarif_dict
from cbom_scanner.orchestrator import ScanOrchestrator


def _make_rsa_cert_pem() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "demo.example.com")])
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


def test_polyglot_repo_cyclonedx_1_6_schema_valid(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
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

    schema_errors = validate_cyclonedx_cbom(bom)
    assert schema_errors == [], f"Schema errors: {schema_errors}"

    # Verify deduplication across app.py (AST) + requirements.txt (manifest) for SHA-256
    sha256_comps = [c for c in bom["components"] if c["name"] == "SHA-256"]
    assert len(sha256_comps) == 1
    assert len(sha256_comps[0]["evidence"]["occurrences"]) >= 2

    sarif = to_sarif_dict(result)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 4

    md = to_markdown(result)
    assert "# CBOM Report:" in md
    assert "SHA-256" in md
    assert json.dumps(bom)
