"""CycloneDX 1.6 CBOM serializer and JSON Schema validator."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import jsonschema
from referencing import Registry, Resource

from cbom_scanner.models import AssetType, CryptoAsset, ScanResult
from cbom_scanner.rules_loader import get_builtin_schemas_dir

_VALID_CDX_MODES: frozenset[str] = frozenset(
    {"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "other", "unknown"}
)
_VALID_CDX_PADDINGS: frozenset[str] = frozenset(
    {"pkcs5", "pkcs7", "pkcs1v15", "oaep", "raw", "other", "unknown"}
)


def _norm_cdx_enum(value: str, allowed: frozenset[str]) -> str:
    lowered = value.strip().lower().replace("-", "")
    if lowered in allowed:
        return lowered
    return "other"


def _build_crypto_properties(asset: CryptoAsset) -> dict[str, Any]:
    props: dict[str, Any] = {"assetType": asset.asset_type.value}

    if asset.asset_type == AssetType.ALGORITHM:
        alg: dict[str, Any] = {}
        if asset.primitive is not None:
            alg["primitive"] = asset.primitive.value
        if asset.parameter_set_identifier:
            alg["parameterSetIdentifier"] = asset.parameter_set_identifier
        if asset.curve:
            alg["curve"] = asset.curve
        if asset.mode:
            alg["mode"] = _norm_cdx_enum(asset.mode, _VALID_CDX_MODES)
        if asset.padding:
            alg["padding"] = _norm_cdx_enum(asset.padding, _VALID_CDX_PADDINGS)
        if asset.crypto_functions:
            alg["cryptoFunctions"] = asset.crypto_functions
        if asset.classical_security_level is not None:
            alg["classicalSecurityLevel"] = asset.classical_security_level
        if asset.nist_quantum_security_level is not None:
            alg["nistQuantumSecurityLevel"] = asset.nist_quantum_security_level
        if alg:
            props["algorithmProperties"] = alg
    elif asset.asset_type == AssetType.CERTIFICATE and asset.certificate_properties:
        cert = asset.certificate_properties
        cert_props: dict[str, Any] = {"certificateFormat": "X.509"}
        if cert.subject_name:
            cert_props["subjectName"] = cert.subject_name
        if cert.issuer_name:
            cert_props["issuerName"] = cert.issuer_name
        if cert.not_valid_before:
            cert_props["notValidBefore"] = cert.not_valid_before
        if cert.not_valid_after:
            cert_props["notValidAfter"] = cert.not_valid_after
        props["certificateProperties"] = cert_props
    elif asset.asset_type == AssetType.PROTOCOL and asset.protocol_properties:
        props["protocolProperties"] = asset.protocol_properties
    elif asset.asset_type == AssetType.RELATED_CRYPTO_MATERIAL:
        props["relatedCryptoMaterialProperties"] = {"type": "other"}

    if asset.oid:
        props["oid"] = asset.oid

    return props


def _build_occurrences(asset: CryptoAsset) -> list[dict[str, Any]]:
    occurrences: list[dict[str, Any]] = []
    for occ in asset.occurrences:
        entry: dict[str, Any] = {"location": occ.location}
        if occ.line is not None and occ.line >= 1:
            entry["line"] = occ.line
        if occ.offset is not None and occ.offset >= 0:
            entry["offset"] = occ.offset
        if occ.symbol:
            entry["symbol"] = occ.symbol
        ctx_parts = [f"source_kind={occ.source_kind.value}", f"confidence={occ.confidence.value}"]
        if occ.layer_digest:
            ctx_parts.append(f"layer={occ.layer_digest}")
        if occ.rule_id:
            ctx_parts.append(f"rule={occ.rule_id}")
        entry["additionalContext"] = "; ".join(ctx_parts)
        occurrences.append(entry)
    return occurrences


def _build_custom_properties(asset: CryptoAsset) -> list[dict[str, str]]:
    props: list[dict[str, str]] = [
        {"name": "cbom-scanner:canonical-id", "value": asset.canonical_id},
        {"name": "cbom-scanner:risk-level", "value": asset.risk_level.value},
        {"name": "cbom-scanner:confidence", "value": asset.confidence.value},
    ]
    if asset.classical_security_level is not None:
        props.append(
            {
                "name": "cbom-scanner:classical-security-level",
                "value": str(asset.classical_security_level),
            }
        )
    if asset.nist_quantum_security_level is not None:
        props.append(
            {
                "name": "cbom-scanner:nist-quantum-security-level",
                "value": str(asset.nist_quantum_security_level),
            }
        )
    if asset.primitive is not None:
        props.append({"name": "cbom-scanner:primitive", "value": asset.primitive.value})
    if asset.risk_tags:
        props.append({"name": "cbom-scanner:risk-tags", "value": ",".join(asset.risk_tags)})
    if asset.recommendation:
        props.append({"name": "cbom-scanner:recommendation", "value": asset.recommendation})
    if asset.certificate_properties:
        cp = asset.certificate_properties
        if cp.signature_algorithm:
            props.append(
                {"name": "cbom-scanner:cert-signature-algorithm", "value": cp.signature_algorithm}
            )
        if cp.public_key_algorithm:
            props.append(
                {"name": "cbom-scanner:cert-public-key-algorithm", "value": cp.public_key_algorithm}
            )
        if cp.key_size is not None:
            props.append({"name": "cbom-scanner:cert-key-size", "value": str(cp.key_size)})
        if cp.fingerprint_sha256:
            props.append(
                {"name": "cbom-scanner:cert-fingerprint-sha256", "value": cp.fingerprint_sha256}
            )
    return props


def to_cyclonedx_dict(result: ScanResult) -> dict[str, Any]:
    """Convert a ScanResult into a CycloneDX 1.6 CBOM dictionary."""
    if result.target_type == "container_image":
        target_name = result.target
    else:
        target_name = Path(result.target).name or result.target

    components: list[dict[str, Any]] = []
    for asset in result.assets:
        comp: dict[str, Any] = {
            "type": "cryptographic-asset",
            "bom-ref": asset.bom_ref,
            "name": asset.name,
            "cryptoProperties": _build_crypto_properties(asset),
            "properties": _build_custom_properties(asset),
        }
        occurrences = _build_occurrences(asset)
        if occurrences:
            comp["evidence"] = {"occurrences": occurrences}
        components.append(comp)

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": result.scanned_at,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "cbom-scanner",
                        "version": result.scanner_version,
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": target_name,
            },
        },
        "components": components,
    }


def to_cyclonedx_json(result: ScanResult, indent: int = 2) -> str:
    """Serialize a ScanResult to CycloneDX 1.6 CBOM JSON."""
    return json.dumps(to_cyclonedx_dict(result), indent=indent)


def validate_cyclonedx_cbom(bom_data: dict[str, Any]) -> list[str]:
    """Validate a CycloneDX CBOM dict against the bundled CycloneDX 1.6 JSON Schema."""
    schemas_dir = get_builtin_schemas_dir()
    bom_schema_path = schemas_dir / "bom-1.6.schema.json"
    if not bom_schema_path.is_file():
        return [f"Bundled schema not found at {bom_schema_path}"]

    bom_schema = json.loads(bom_schema_path.read_text(encoding="utf-8"))
    resources_list: list[tuple[str, Resource[Any]]] = []
    for fname in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        fpath = schemas_dir / fname
        if fpath.is_file():
            doc = json.loads(fpath.read_text(encoding="utf-8"))
            res = Resource.from_contents(doc)
            resources_list.append((f"http://cyclonedx.org/schema/{fname}", res))
            resources_list.append((fname, res))

    registry: Registry[Any] = Registry().with_resources(resources_list)
    validator_cls = jsonschema.validators.validator_for(bom_schema)
    validator = validator_cls(bom_schema, registry=registry)
    errors = sorted(
        validator.iter_errors(bom_data),
        key=lambda e: [str(p) for p in e.path],
    )
    return [f"{'.'.join(str(p) for p in err.path) or '<root>'}: {err.message}" for err in errors]
