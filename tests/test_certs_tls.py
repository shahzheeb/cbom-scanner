"""Tests for X.509 certificate and TLS config scanner."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from cbom_scanner.aggregator import aggregate_findings
from cbom_scanner.catalog import AlgorithmCatalog
from cbom_scanner.models import AssetType, RiskLevel
from cbom_scanner.rules_loader import load_rules
from cbom_scanner.scanners.certs_tls import CertsTLSScanner


def _make_self_signed_cert(key_kind: str) -> bytes:
    if key_kind == "rsa2048":
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    else:
        key = ec.generate_private_key(ec.SECP256R1())

    cn = f"{key_kind}.example.com"
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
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


def test_cert_and_tls_config_scanning(tmp_path: Path) -> None:
    pem_path = tmp_path / "server.pem"
    pem_path.write_bytes(_make_self_signed_cert("rsa2048"))

    nginx_conf = tmp_path / "nginx.conf"
    nginx_conf.write_text(
        "ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;\n"
        "ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:TLS_AES_256_GCM_SHA384;\n",
        encoding="utf-8",
    )

    scanner = CertsTLSScanner()
    raw = scanner.scan_file(pem_path) + scanner.scan_file(nginx_conf)

    rules = load_rules()
    assets = aggregate_findings(raw, AlgorithmCatalog(rules.algorithms))

    certs = [a for a in assets if a.asset_type == AssetType.CERTIFICATE]
    assert len(certs) == 1
    assert certs[0].certificate_properties is not None
    assert certs[0].certificate_properties.key_size == 2048
    assert certs[0].risk_level == RiskLevel.QUANTUM_VULNERABLE

    protos = {a.canonical_id: a for a in assets if a.asset_type == AssetType.PROTOCOL}
    assert "TLS-1.1" in protos
    assert protos["TLS-1.1"].risk_level == RiskLevel.BROKEN
    assert "TLS-1.3" in protos
