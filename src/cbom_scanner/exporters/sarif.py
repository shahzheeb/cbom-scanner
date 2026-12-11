"""SARIF 2.1.0 exporter for CI code scanning integration."""

from __future__ import annotations

import json
from typing import Any

from cbom_scanner.models import RiskLevel, ScanResult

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
        rule_id = f"cbom/{asset.canonical_id.lower()}"
        level = _RISK_TO_SARIF_LEVEL.get(asset.risk_level, "note")
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": asset.name,
                "shortDescription": {"text": f"Cryptographic asset detected: {asset.name}"},
                "fullDescription": {
                    "text": asset.recommendation
                    or f"{asset.name} ({asset.risk_level.value}, conf: {asset.confidence.value})"
                },
                "defaultConfiguration": {"level": level},
                "properties": {
                    "riskLevel": asset.risk_level.value,
                    "tags": ["cryptography", *asset.risk_tags],
                },
            }

        for occ in asset.occurrences:
            phys_loc: dict[str, Any] = {"artifactLocation": {"uri": occ.location}}
            if occ.line is not None and occ.line >= 1:
                phys_loc["region"] = {
                    "startLine": occ.line,
                    **({"startColumn": occ.column} if occ.column and occ.column >= 1 else {}),
                }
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
