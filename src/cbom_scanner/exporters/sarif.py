"""SARIF 2.1.0 exporter for CI code scanning integration."""

from __future__ import annotations

import json
from typing import Any

from cbom_scanner.models import AssetType, RiskLevel, ScanResult

_RISK_TO_SARIF_LEVEL: dict[RiskLevel, str] = {
    RiskLevel.BROKEN: "error",
    RiskLevel.WEAK: "warning",
    RiskLevel.QUANTUM_VULNERABLE: "warning",
    RiskLevel.QUANTUM_SAFE: "note",
    RiskLevel.UNKNOWN: "note",
}


def to_sarif_dict(result: ScanResult) -> dict[str, Any]:
    """Convert a ScanResult to a SARIF 2.1.0 dictionary."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for asset in result.assets:
        if asset.asset_type == AssetType.CERTIFICATE:
            rule_id = "cbom/x509-certificate"
            rule_name = "X.509 Certificate"
            short_desc = "X.509 cryptographic certificate detected"
        else:
            rule_id = f"cbom/{asset.canonical_id.lower()}"
            rule_name = asset.name
            short_desc = f"Cryptographic asset detected: {asset.name}"

        level = _RISK_TO_SARIF_LEVEL.get(asset.risk_level, "note")
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": rule_name,
                "shortDescription": {"text": short_desc},
                "fullDescription": {
                    "text": asset.recommendation
                    or f"{rule_name} ({asset.risk_level.value}, conf: {asset.confidence.value})"
                },
                "defaultConfiguration": {"level": level},
                "properties": {
                    "riskLevel": asset.risk_level.value,
                    "tags": ["cryptography", *asset.risk_tags],
                },
            }

        for occ in asset.occurrences:
            phys_loc: dict[str, Any] = {"artifactLocation": {"uri": occ.location}}
            region: dict[str, Any] = {}
            if occ.line is not None and occ.line >= 1:
                region["startLine"] = occ.line
                if occ.column and occ.column >= 1:
                    region["startColumn"] = occ.column
            elif occ.offset is not None and occ.offset >= 0:
                region["byteOffset"] = occ.offset
            if occ.snippet:
                region["snippet"] = {"text": occ.snippet}
            if region:
                phys_loc["region"] = region

            msg = (
                f"Detected {asset.name} [{asset.risk_level.value}] "
                f"via {occ.source_kind.value} (confidence: {occ.confidence.value})."
            )
            if asset.recommendation:
                msg = f"{msg} {asset.recommendation}"

            sarif_results.append(
                {
                    "ruleId": rule_id,
                    "level": level,
                    "message": {"text": msg},
                    "locations": [{"physicalLocation": phys_loc}],
                    "partialFingerprints": {
                        "bomRef": asset.bom_ref,
                    },
                }
            )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "cbom-scanner",
                        "version": result.scanner_version,
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def to_sarif_json(result: ScanResult, indent: int = 2) -> str:
    """Serialize a ScanResult to SARIF 2.1.0 JSON."""
    return json.dumps(to_sarif_dict(result), indent=indent)
