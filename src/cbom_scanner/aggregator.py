"""Canonical asset deduplication, evidence merging, and confidence scoring."""

from __future__ import annotations

import hashlib
import re

from cbom_scanner.catalog import AlgorithmCatalog
from cbom_scanner.models import (
    AssetType,
    Confidence,
    CryptoAsset,
    Occurrence,
    Primitive,
    RawFinding,
    RiskLevel,
)

_CONFIDENCE_RANK: dict[Confidence, int] = {
    Confidence.HIGH: 3,
    Confidence.MEDIUM: 2,
    Confidence.LOW: 1,
}


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return slug or "unknown"


def _make_bom_ref(asset_type: AssetType, canonical_id: str) -> str:
    digest = hashlib.sha256(f"{asset_type.value}:{canonical_id}".encode()).hexdigest()[:8]
    return f"crypto/{asset_type.value}/{_slugify(canonical_id)}-{digest}"


def _occurrence_key(occ: Occurrence) -> tuple[object, ...]:
    return (
        occ.location,
        occ.line,
        occ.offset,
        occ.symbol,
        occ.layer_digest,
        occ.source_kind.value,
    )


def _first_non_none(findings: list[RawFinding], attr: str) -> object | None:
    ordered = sorted(
        findings,
        key=lambda f: _CONFIDENCE_RANK[f.occurrence.confidence],
        reverse=True,
    )
    for f in ordered:
        val: object = getattr(f, attr, None)
        if val is not None:
            return val
    return None


def aggregate_findings(
    raw_findings: list[RawFinding],
    catalog: AlgorithmCatalog,
) -> list[CryptoAsset]:
    """Deduplicate raw findings into enriched CryptoAsset records."""
    grouped: dict[tuple[AssetType, str], list[RawFinding]] = {}
    for finding in raw_findings:
        canonical_id = catalog.normalize_id(finding)
        effective_type = finding.asset_type
        if effective_type != AssetType.CERTIFICATE:
            meta_type = catalog.lookup(canonical_id).get("asset_type")
            if meta_type in (AssetType.PROTOCOL.value, AssetType.ALGORITHM.value):
                effective_type = AssetType(meta_type)
        grouped.setdefault((effective_type, canonical_id), []).append(finding)

    assets: list[CryptoAsset] = []
    for (asset_type, canonical_id), findings in sorted(
        grouped.items(), key=lambda item: (item[0][0].value, item[0][1])
    ):
        seen_occ: set[tuple[object, ...]] = set()
        occurrences: list[Occurrence] = []
        best_conf = Confidence.LOW
        for f in findings:
            key = _occurrence_key(f.occurrence)
            if key not in seen_occ:
                seen_occ.add(key)
                occurrences.append(f.occurrence)
            if _CONFIDENCE_RANK[f.occurrence.confidence] > _CONFIDENCE_RANK[best_conf]:
                best_conf = f.occurrence.confidence

        occurrences.sort(key=lambda o: (o.location, o.line or 0, o.offset or 0, o.symbol or ""))

        first = findings[0]
        if asset_type == AssetType.CERTIFICATE and first.certificate_metadata:
            cert_meta = first.certificate_metadata
            risk_level, risk_tags, recommendation = catalog.classify_certificate(first)
            c_bits = catalog.certificate_classical_bits(cert_meta, risk_level)
            name = cert_meta.subject_name or f"Certificate {canonical_id}"
            assets.append(
                CryptoAsset(
                    bom_ref=_make_bom_ref(asset_type, canonical_id),
                    canonical_id=canonical_id,
                    name=name,
                    asset_type=AssetType.CERTIFICATE,
                    oid=first.oid,
                    curve=first.curve,
                    classical_security_level=c_bits,
                    nist_quantum_security_level=0 if risk_level != RiskLevel.QUANTUM_SAFE else 1,
                    risk_level=risk_level,
                    risk_tags=risk_tags,
                    recommendation=recommendation,
                    confidence=best_conf,
                    occurrences=occurrences,
                    certificate_properties=cert_meta,
                )
            )
            continue

        meta = catalog.lookup(canonical_id)
        primitive_raw = meta.get("primitive")
        primitive = Primitive(primitive_raw) if primitive_raw else None
        risk_raw = meta.get("risk_level", RiskLevel.UNKNOWN.value)
        risk_level = RiskLevel(risk_raw)

        merged_key_size = _first_non_none(findings, "key_size")
        merged_mode = _first_non_none(findings, "mode")
        merged_padding = _first_non_none(findings, "padding")
        merged_curve = _first_non_none(findings, "curve")
        merged_oid = _first_non_none(findings, "oid")
        merged_proto_ver = _first_non_none(findings, "protocol_version")

        protocol_props: dict[str, object] | None = None
        if asset_type == AssetType.PROTOCOL:
            suites = sorted({s for f in findings for s in f.cipher_suites})
            proto_name = str(meta.get("name", canonical_id))
            proto_ver = str(merged_proto_ver or proto_name.replace("TLS ", "").replace("SSL ", ""))
            proto_kind = "tls" if proto_name.upper().startswith(("TLS", "SSL")) else "other"
            protocol_props = {
                "type": proto_kind,
                "version": proto_ver,
                **({"cipherSuites": [{"name": s} for s in suites]} if suites else {}),
            }

        assets.append(
            CryptoAsset(
                bom_ref=_make_bom_ref(asset_type, canonical_id),
                canonical_id=canonical_id,
                name=str(meta.get("name", canonical_id)),
                asset_type=asset_type,
                primitive=primitive,
                parameter_set_identifier=(
                    str(meta["parameter_set"])
                    if meta.get("parameter_set") is not None
                    else (str(merged_key_size) if merged_key_size else None)
                ),
                mode=meta.get("mode") or (str(merged_mode) if merged_mode else None),
                padding=str(merged_padding) if merged_padding else None,
                curve=meta.get("curve") or (str(merged_curve) if merged_curve else None),
                oid=meta.get("oid") or (str(merged_oid) if merged_oid else None),
                crypto_functions=list(meta.get("crypto_functions", [])),
                classical_security_level=meta.get("classical_security_level"),
                nist_quantum_security_level=meta.get("nist_quantum_security_level"),
                risk_level=risk_level,
                risk_tags=list(meta.get("risk_tags", [])),
                recommendation=meta.get("recommendation"),
                confidence=best_conf,
                occurrences=occurrences,
                protocol_properties=protocol_props,
            )
        )

    return assets
