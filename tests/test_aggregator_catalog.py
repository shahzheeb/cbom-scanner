"""Unit tests for AlgorithmCatalog, aggregate_findings, ScanContext, and rule loading."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cbom_scanner.aggregator import aggregate_findings
from cbom_scanner.catalog import AlgorithmCatalog
from cbom_scanner.models import (
    AssetType,
    CertificateMetadata,
    Confidence,
    Occurrence,
    RawFinding,
    RiskLevel,
    SourceKind,
)
from cbom_scanner.rules_loader import load_rules
from cbom_scanner.scanners.base import ScanContext


def _occ(
    location: str = "app.py",
    line: int | None = 1,
    confidence: Confidence = Confidence.MEDIUM,
    source_kind: SourceKind = SourceKind.SOURCE_AST,
) -> Occurrence:
    return Occurrence(
        location=location,
        line=line,
        source_kind=source_kind,
        confidence=confidence,
    )


def test_catalog_normalize_and_lookup() -> None:
    rules = load_rules()
    cat = AlgorithmCatalog(rules.algorithms)

    assert (
        cat.normalize_id(RawFinding(algorithm_hint="RSA", key_size=1536, occurrence=_occ()))
        == "RSA-1536"
    )
    assert (
        cat.normalize_id(RawFinding(algorithm_hint="RSA", key_size=3072, occurrence=_occ()))
        == "RSA-3072"
    )
    assert (
        cat.normalize_id(RawFinding(algorithm_hint="AES-GCM", key_size=128, occurrence=_occ()))
        == "AES-128-GCM"
    )
    assert (
        cat.normalize_id(RawFinding(algorithm_hint="AES", key_size=128, occurrence=_occ())) == "AES"
    )
    assert (
        cat.normalize_id(
            RawFinding(algorithm_hint="AES", key_size=192, mode="cbc", occurrence=_occ())
        )
        == "AES-192-CBC"
    )
    assert (
        cat.normalize_id(RawFinding(algorithm_hint="ec", curve="P-384", occurrence=_occ()))
        == "ECDSA-P384"
    )
    assert (
        cat.normalize_id(
            RawFinding(algorithm_hint="SSLv3", asset_type=AssetType.PROTOCOL, occurrence=_occ())
        )
        == "SSL-3.0"
    )
    assert cat.normalize_id(RawFinding(algorithm_hint="shake256", occurrence=_occ())) == "SHAKE256"
    assert cat.normalize_id(RawFinding(algorithm_hint="   ", occurrence=_occ())) == "UNKNOWN"

    r1536 = cat.lookup("RSA-1536")
    assert r1536["risk_level"] == "broken"
    assert r1536["classical_security_level"] == 80

    rbad = cat.lookup("RSA-BAD")
    assert rbad["risk_level"] == "quantum_vulnerable"
    assert rbad["parameter_set"] == "2048"


def test_catalog_certificate_classification_and_bits() -> None:
    rules = load_rules()
    cat = AlgorithmCatalog(rules.algorithms)
    now = datetime.now(UTC)

    # None metadata
    assert cat.classify_certificate(
        RawFinding(algorithm_hint="x", asset_type=AssetType.CERTIFICATE, occurrence=_occ())
    ) == (
        RiskLevel.UNKNOWN,
        [],
        None,
    )

    # Hyphenated SHA-1 signature + RSA-4096 -> BROKEN, 0 bits
    sha1_cert = CertificateMetadata(
        subject_name="CN=old",
        issuer_name="CN=old",
        signature_algorithm="sha-1",
        public_key_algorithm="RSA",
        key_size=4096,
        fingerprint_sha256="aa" * 32,
    )
    risk, tags, _ = cat.classify_certificate(
        RawFinding(
            algorithm_hint="x",
            asset_type=AssetType.CERTIFICATE,
            certificate_metadata=sha1_cert,
            occurrence=_occ(),
        )
    )
    assert risk == RiskLevel.BROKEN
    assert "self-signed" in tags
    assert cat.certificate_classical_bits(sha1_cert, risk) == 0

    # Expired EC P-384 cert -> WEAK, 192 bits
    expired_ec = CertificateMetadata(
        subject_name="CN=exp",
        issuer_name="CN=ca",
        signature_algorithm="ecdsa-with-SHA384",
        public_key_algorithm="EC (secp384r1)",
        key_size=384,
        not_valid_before=(now - timedelta(days=30)).isoformat(),
        not_valid_after=(now - timedelta(days=1)).isoformat(),
        fingerprint_sha256="bb" * 32,
    )
    risk_e, tags_e, _ = cat.classify_certificate(
        RawFinding(
            algorithm_hint="x",
            asset_type=AssetType.CERTIFICATE,
            certificate_metadata=expired_ec,
            occurrence=_occ(),
        )
    )
    assert risk_e == RiskLevel.WEAK
    assert "expired" in tags_e
    assert cat.certificate_classical_bits(expired_ec, risk_e) == 192

    # Weak EC < 224 & DSA < 2048 -> BROKEN
    weak_ec = CertificateMetadata(
        public_key_algorithm="EC (secp192r1)",
        key_size=192,
        signature_algorithm="ecdsa-with-SHA256",
        fingerprint_sha256="cc" * 32,
    )
    assert (
        cat.classify_certificate(
            RawFinding(
                algorithm_hint="x",
                asset_type=AssetType.CERTIFICATE,
                certificate_metadata=weak_ec,
                occurrence=_occ(),
            )
        )[0]
        == RiskLevel.BROKEN
    )

    weak_dsa = CertificateMetadata(
        public_key_algorithm="DSA",
        key_size=1024,
        signature_algorithm="dsa_with_SHA256",
        fingerprint_sha256="dd" * 32,
    )
    assert (
        cat.classify_certificate(
            RawFinding(
                algorithm_hint="x",
                asset_type=AssetType.CERTIFICATE,
                certificate_metadata=weak_dsa,
                occurrence=_occ(),
            )
        )[0]
        == RiskLevel.BROKEN
    )


def test_aggregate_findings_merges_metadata_promotes_protocol_and_confidence() -> None:
    rules = load_rules()
    cat = AlgorithmCatalog(rules.algorithms)
    raw = [
        RawFinding(
            algorithm_hint="TLS-1.2",
            asset_type=AssetType.ALGORITHM,
            occurrence=_occ(
                "libssl.so.3",
                line=None,
                confidence=Confidence.LOW,
                source_kind=SourceKind.BINARY_LIBRARY,
            ),
        ),
        RawFinding(
            algorithm_hint="TLSv1.2",
            asset_type=AssetType.PROTOCOL,
            protocol_version="1.2",
            cipher_suites=["TLS_AES_256_GCM_SHA384", "ECDHE-RSA-AES256-GCM-SHA384"],
            occurrence=_occ(
                "nginx.conf", line=4, confidence=Confidence.HIGH, source_kind=SourceKind.TLS_CONFIG
            ),
        ),
        RawFinding(
            algorithm_hint="AES",
            mode=None,
            occurrence=_occ(
                "requirements.txt",
                line=1,
                confidence=Confidence.LOW,
                source_kind=SourceKind.DEPENDENCY_MANIFEST,
            ),
        ),
        RawFinding(
            algorithm_hint="AES",
            mode="ctr",
            key_size=256,
            oid="2.16.840.1.101.3.4.1.42",
            occurrence=_occ(
                "app.py", line=10, confidence=Confidence.HIGH, source_kind=SourceKind.SOURCE_AST
            ),
        ),
    ]
    assets = aggregate_findings(raw, cat)
    by_cid = {(a.asset_type, a.canonical_id): a for a in assets}

    assert (AssetType.PROTOCOL, "TLS-1.2") in by_cid
    tls12 = by_cid[(AssetType.PROTOCOL, "TLS-1.2")]
    assert tls12.confidence == Confidence.HIGH
    assert len(tls12.occurrences) == 2
    assert tls12.protocol_properties is not None
    assert [s["name"] for s in tls12.protocol_properties["cipherSuites"]] == [
        "ECDHE-RSA-AES256-GCM-SHA384",
        "TLS_AES_256_GCM_SHA384",
    ]


def test_scan_context_and_custom_rules_override(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    inside = root / "src" / "a.py"
    inside.parent.mkdir()
    inside.write_text("", encoding="utf-8")
    outside = tmp_path / "other.py"
    outside.write_text("", encoding="utf-8")

    ctx = ScanContext(root_dir=root, virtual_prefix="oci://demo:1.0/")
    assert ctx.format_location(inside) == "oci://demo:1.0/src/a.py"
    assert ctx.format_location(outside).startswith("oci://demo:1.0/")

    custom_dir = tmp_path / "custom_rules"
    (custom_dir / "source").mkdir(parents=True)
    (custom_dir / "source" / "python.yaml").write_text(
        "rules:\n"
        "  - id: py-hashlib-md5\n"
        "    algorithm: MD5\n"
        "    call_patterns: ['hashlib.md5']\n"
        "    confidence: low\n",
        encoding="utf-8",
    )
    bundle = load_rules(custom_dir)
    md5_rules = [r for r in bundle.source_rules["python"] if r.id == "py-hashlib-md5"]
    assert len(md5_rules) == 1
    assert md5_rules[0].confidence == Confidence.LOW

    with pytest.raises(FileNotFoundError):
        load_rules(tmp_path / "missing_rules_dir")
