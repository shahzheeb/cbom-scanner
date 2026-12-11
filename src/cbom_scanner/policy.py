"""Policy evaluation and CBOM diffing."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from cbom_scanner.models import (
    AssetType,
    Confidence,
    CryptoAsset,
    PolicyConfig,
    PolicyEvaluation,
    PolicyRule,
    PolicySeverity,
    PolicyViolation,
    Primitive,
    RiskLevel,
)
from cbom_scanner.rules_loader import RuleBundle

_CONFIDENCE_RANK: dict[Confidence, int] = {
    Confidence.LOW: 1,
    Confidence.MEDIUM: 2,
    Confidence.HIGH: 3,
}


def resolve_policy(policy_spec: str, rules: RuleBundle) -> PolicyConfig:
    """Load a built-in policy preset by name or a custom YAML policy file path."""
    if policy_spec in rules.policies:
        return rules.policies[policy_spec]
    path = Path(policy_spec)
    if path.is_file():
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        return PolicyConfig.model_validate(data)
    available = ", ".join(sorted(rules.policies))
    raise ValueError(f"Unknown policy '{policy_spec}'. Available presets: {available}")


def _matches_rule(asset: CryptoAsset, rule: PolicyRule) -> bool:
    m = rule.match
    if (
        m.min_confidence is not None
        and _CONFIDENCE_RANK[asset.confidence] < _CONFIDENCE_RANK[m.min_confidence]
    ):
        return False

    matched_condition = False
    if m.risk_levels:
        if asset.risk_level not in m.risk_levels:
            return False
        matched_condition = True

    if m.algorithms:
        alg_set = {a.upper() for a in m.algorithms}
        if asset.canonical_id.upper() not in alg_set and asset.name.upper() not in alg_set:
            return False
        matched_condition = True

    if m.primitives:
        if asset.primitive not in m.primitives:
            return False
        matched_condition = True

    if m.min_classical_bits is not None:
        if (
            asset.classical_security_level is None
            or asset.classical_security_level >= m.min_classical_bits
        ):
            return False
        matched_condition = True

    if m.max_nist_quantum_level is not None:
        if (
            asset.nist_quantum_security_level is None
            or asset.nist_quantum_security_level > m.max_nist_quantum_level
        ):
            return False
        matched_condition = True

    return matched_condition


def evaluate_policy(
    assets: list[CryptoAsset],
    policy: PolicyConfig,
    fail_on_levels: list[RiskLevel] | None = None,
) -> PolicyEvaluation:
    """Evaluate assets against a PolicyConfig and optional --fail-on risk levels."""
    violations: list[PolicyViolation] = []
    for asset in assets:
        for rule in policy.rules:
            if _matches_rule(asset, rule):
                violations.append(
                    PolicyViolation(
                        rule_id=rule.id,
                        severity=rule.severity,
                        description=rule.description,
                        asset_bom_ref=asset.bom_ref,
                        asset_name=asset.name,
                        risk_level=asset.risk_level,
                        occurrence_count=len(asset.occurrences),
                    )
                )

    if fail_on_levels:
        fail_set = set(fail_on_levels)
        for asset in assets:
            if asset.risk_level in fail_set:
                violations.append(
                    PolicyViolation(
                        rule_id=f"fail-on-{asset.risk_level.value}",
                        severity=PolicySeverity.FAIL,
                        description=(
                            f"Asset '{asset.name}' matched --fail-on={asset.risk_level.value}."
                        ),
                        asset_bom_ref=asset.bom_ref,
                        asset_name=asset.name,
                        risk_level=asset.risk_level,
                        occurrence_count=len(asset.occurrences),
                    )
                )

    fail_count = sum(1 for v in violations if v.severity == PolicySeverity.FAIL)
    warn_count = sum(1 for v in violations if v.severity == PolicySeverity.WARN)
    info_count = sum(1 for v in violations if v.severity == PolicySeverity.INFO)

    return PolicyEvaluation(
        policy_name=policy.name,
        passed=fail_count == 0,
        fail_count=fail_count,
        warn_count=warn_count,
        info_count=info_count,
        violations=violations,
    )


def assets_from_cyclonedx_dict(bom: dict[str, Any]) -> list[CryptoAsset]:
    """Reconstruct lightweight CryptoAsset objects from a CycloneDX 1.6 CBOM JSON dict."""
    assets: list[CryptoAsset] = []
    for comp in bom.get("components", []):
        if comp.get("type") != "cryptographic-asset":
            continue
        crypto = comp.get("cryptoProperties", {})
        alg = crypto.get("algorithmProperties", {})
        props = {p["name"]: p["value"] for p in comp.get("properties", []) if "name" in p}
        risk_str = props.get("cbom-scanner:risk-level", RiskLevel.UNKNOWN.value)
        conf_str = props.get("cbom-scanner:confidence", Confidence.MEDIUM.value)
        prim_str = alg.get("primitive")

        # Keep placeholder occurrence count accurately for policy reporting
        occ_list = comp.get("evidence", {}).get("occurrences", [])
        from cbom_scanner.models import Occurrence, SourceKind

        parsed_occs = [
            Occurrence(
                location=str(o.get("location", "unknown")),
                line=o.get("line"),
                offset=o.get("offset"),
                symbol=o.get("symbol"),
                source_kind=SourceKind.SOURCE_AST,
                confidence=Confidence(conf_str),
            )
            for o in occ_list
        ]

        assets.append(
            CryptoAsset(
                bom_ref=str(comp.get("bom-ref", comp.get("name", "unknown"))),
                canonical_id=str(
                    props.get("cbom-scanner:canonical-id", comp.get("name", "unknown"))
                ),
                name=str(comp.get("name", "unknown")),
                asset_type=AssetType(crypto.get("assetType", AssetType.ALGORITHM.value)),
                primitive=Primitive(prim_str) if prim_str else None,
                classical_security_level=alg.get("classicalSecurityLevel"),
                nist_quantum_security_level=alg.get("nistQuantumSecurityLevel"),
                risk_level=RiskLevel(risk_str),
                confidence=Confidence(conf_str),
                occurrences=parsed_occs,
            )
        )
    return assets


def diff_cboms(old_bom: dict[str, Any], new_bom: dict[str, Any]) -> dict[str, Any]:
    """Compute added, removed, and changed cryptographic assets between two CBOM dicts."""
    old_assets = {a.canonical_id: a for a in assets_from_cyclonedx_dict(old_bom)}
    new_assets = {a.canonical_id: a for a in assets_from_cyclonedx_dict(new_bom)}

    added = [
        {
            "canonical_id": cid,
            "name": new_assets[cid].name,
            "risk_level": new_assets[cid].risk_level.value,
            "occurrences": len(new_assets[cid].occurrences),
        }
        for cid in sorted(set(new_assets) - set(old_assets))
    ]
    removed = [
        {
            "canonical_id": cid,
            "name": old_assets[cid].name,
            "risk_level": old_assets[cid].risk_level.value,
            "occurrences": len(old_assets[cid].occurrences),
        }
        for cid in sorted(set(old_assets) - set(new_assets))
    ]
    changed = []
    for cid in sorted(set(old_assets) & set(new_assets)):
        old_a = old_assets[cid]
        new_a = new_assets[cid]
        if old_a.risk_level != new_a.risk_level or len(old_a.occurrences) != len(new_a.occurrences):
            changed.append(
                {
                    "canonical_id": cid,
                    "name": new_a.name,
                    "old_risk": old_a.risk_level.value,
                    "new_risk": new_a.risk_level.value,
                    "old_occurrences": len(old_a.occurrences),
                    "new_occurrences": len(new_a.occurrences),
                }
            )

    return {"added": added, "removed": removed, "changed": changed}
