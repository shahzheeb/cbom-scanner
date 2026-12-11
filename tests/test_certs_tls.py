"""Tests for X.509 certificate and TLS config scanner."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from cbom_scanner.aggregator import aggregate_findings
from cbom_scanner.catalog import AlgorithmCatalog
from cbom_scanner.models import AssetType, RiskLevel
from cbom_scanner.rules_loader import load_rules
from cbom_scanner.scanners.certs_tls import CertsTLSScanner


def _make_cert(
    key_kind: str,
    encoding: serialization.Encoding = serialization.Encoding.PEM,
    hash_alg: hashes.HashAlgorithm | None = None,
    expired: bool = False,
) -> bytes:
    if key_kind == "rsa2048":
        key: object = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    elif key_kind == "rsa1024":
        key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    elif key_kind == "ec256":
        key = ec.generate_private_key(ec.SECP256R1())
    elif key_kind == "ed25519":
        key = ed25519.Ed25519PrivateKey.generate()
    else:
        key = dsa.generate_private_key(key_size=1024)

    cn = f"{key_kind}.example.com"
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(UTC)
    nvb = now - timedelta(days=30)
    nva = (now - timedelta(days=1)) if expired else (now + timedelta(days=365))

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())  # type: ignore[attr-defined]
        .serial_number(x509.random_serial_number())
        .not_valid_before(nvb)
        .not_valid_after(nva)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(cn)]),
            critical=False,
        )
    )
    sig_hash = None if key_kind == "ed25519" else (hash_alg or hashes.SHA256())
    cert = builder.sign(key, sig_hash)  # type: ignore[arg-type]
    return cert.public_bytes(encoding)


def test_cert_variants_der_multi_pem_and_tls_configs(tmp_path: Path) -> None:
    pem_chain = tmp_path / "chain.pem"
    pem_chain.write_bytes(_make_cert("rsa2048") + _make_cert("ec256") + _make_cert("ed25519"))

    der_cert = tmp_path / "legacy.der"
    der_cert.write_bytes(_make_cert("rsa1024", encoding=serialization.Encoding.DER))

    dsa_cert = tmp_path / "dsa.pem"
    dsa_cert.write_bytes(_make_cert("dsa1024"))

    exp_cert = tmp_path / "expired.pem"
    exp_cert.write_bytes(_make_cert("ec256", expired=True))

    corrupt_pem = tmp_path / "corrupt.pem"
    corrupt_pem.write_text(
        "-----BEGIN CERTIFICATE-----\nbad\n-----END CERTIFICATE-----\n", encoding="utf-8"
    )

    nginx_conf = tmp_path / "nginx.conf"
    nginx_conf.write_text(
        "# ssl_ciphers RC4-MD5;\n"
        "SSLProtocol all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1\n"
        "ssl_protocols SSLv3 TLSv1.2 TLSv1.3;\n"
        "ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:TLS_AES_256_GCM_SHA384;\n",
        encoding="utf-8",
    )

    cipher_only = tmp_path / "apache.conf"
    cipher_only.write_text("SSLCipherSuite RC4-MD5:DES-CBC3-SHA\n", encoding="utf-8")

    envoy_cfg = tmp_path / "envoy.yaml"
    envoy_cfg.write_text("tls_minimum_protocol_version: TLSv1_2\n", encoding="utf-8")

    non_tls = tmp_path / "app.yaml"
    non_tls.write_text("name: demo\nport: 8080\n", encoding="utf-8")

    scanner = CertsTLSScanner()
    raw = []
    for p in (
        pem_chain,
        der_cert,
        dsa_cert,
        exp_cert,
        corrupt_pem,
        nginx_conf,
        cipher_only,
        envoy_cfg,
        non_tls,
    ):
        raw.extend(scanner.scan_file(p))

    rules = load_rules()
    assets = aggregate_findings(raw, AlgorithmCatalog(rules.algorithms))

    certs = [a for a in assets if a.asset_type == AssetType.CERTIFICATE]
    assert len(certs) == 6
    by_cn = {c.name: c for c in certs}
    assert by_cn["CN=rsa2048.example.com"].classical_security_level == 112
    assert by_cn["CN=rsa2048.example.com"].certificate_properties is not None
    assert by_cn["CN=rsa2048.example.com"].certificate_properties.subject_alternative_names == [
        "rsa2048.example.com"
    ]
    assert by_cn["CN=ec256.example.com"].classical_security_level == 128
    assert by_cn["CN=rsa1024.example.com"].risk_level == RiskLevel.BROKEN
    assert by_cn["CN=dsa1024.example.com"].risk_level == RiskLevel.BROKEN

    protos = {a.canonical_id: a for a in assets if a.asset_type == AssetType.PROTOCOL}
    assert "SSL-3.0" in protos
    assert protos["SSL-3.0"].risk_level == RiskLevel.BROKEN
    # Negated -SSLv2, -TLSv1, -TLSv1.1 must NOT be reported as active
    assert "SSL-2.0" not in protos
    assert "TLS-1.0" not in protos
    assert "TLS-1.1" not in protos
    assert "TLS-1.2" in protos
    assert "TLS-1.3" in protos
    assert protos["TLS-1.2"].protocol_properties is not None
    suites = [s["name"] for s in protos["TLS-1.2"].protocol_properties["cipherSuites"]]
    assert "ECDHE-RSA-AES256-GCM-SHA384" in suites
    assert "RC4-MD5" not in suites  # commented-out cipher in nginx.conf must not leak

    algs = {a.canonical_id: a for a in assets if a.asset_type == AssetType.ALGORITHM}
    assert {"RC4", "3DES", "MD5"}.issubset(algs)
