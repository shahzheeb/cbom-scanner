"""Policy evaluation and CBOM diffing."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from cbom_scanner.models import (
    AssetType,
    Confidence,
    CryptoAsset,
    Occurrence,
    PolicyConfig,
    PolicyEvaluation,
    PolicyRule,
    PolicySeverity,
    PolicyViolation,
    Primitive,
    RiskLevel,
    SourceKind,
)
from cbom_scanner.rules_loader import RuleBundle

_CONFIDENCE_RANK: dict[Confidence, int] = {
    Confidence.LOW: 1,
    Confidence.MEDIUM: 2,
    Confidence.HIGH: 3,
}

_CTX_KV_RE = re.compile(r"([a-z_]+)=([^;]+)")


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


def _parse_int_opt(raw: object) -> int | None:
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        try:
            return int(raw)
        except ValueError:
            return None
    return None


def assets_from_cyclonedx_dict(bom: dict[str, Any]) -> list[CryptoAsset]:
    """Reconstruct CryptoAsset objects from a CycloneDX 1.6 CBOM JSON dict."""
    raw_components = bom.get("components")
    if not isinstance(raw_components, list):
        return []

    assets: list[CryptoAsset] = []
    for comp in raw_components:
        if not isinstance(comp, dict) or comp.get("type") != "cryptographic-asset":
            continue
        crypto = comp.get("cryptoProperties") or {}
        alg = crypto.get("algorithmProperties") or {}
        raw_props = comp.get("properties") or []
        props = {
            str(p["name"]): str(p.get("value", ""))
            for p in raw_props
            if isinstance(p, dict) and "name" in p
        }

        risk_str = props.get("cbom-scanner:risk-level", RiskLevel.UNKNOWN.value)
        conf_str = props.get("cbom-scanner:confidence", Confidence.MEDIUM.value)
        prim_str = alg.get("primitive") or props.get("cbom-scanner:primitive")

        c_bits = _parse_int_opt(
            alg.get("classicalSecurityLevel")
            if alg.get("classicalSecurityLevel") is not None
            else props.get("cbom-scanner:classical-security-level")
        )
        q_level = _parse_int_opt(
            alg.get("nistQuantumSecurityLevel")
            if alg.get("nistQuantumSecurityLevel") is not None
            else props.get("cbom-scanner:nist-quantum-security-level")
        )

        occ_list = (comp.get("evidence") or {}).get("occurrences") or []
        parsed_occs: list[Occurrence] = []
        for o in occ_list:
            if not isinstance(o, dict):
                continue
            ctx_map = {
                k.strip(): v.strip()
                for k, v in _CTX_KV_RE.findall(str(o.get("additionalContext", "")))
            }
            sk_raw = ctx_map.get("source_kind", SourceKind.SOURCE_AST.value)
            occ_conf_raw = ctx_map.get("confidence", conf_str)
            try:
                sk = SourceKind(sk_raw)
            except ValueError:
                sk = SourceKind.SOURCE_AST
            try:
                occ_conf = Confidence(occ_conf_raw)
            except ValueError:
                occ_conf = Confidence.MEDIUM

            parsed_occs.append(
                Occurrence(
                    location=str(o.get("location", "unknown")),
                    line=o.get("line"),
                    offset=o.get("offset"),
                    symbol=o.get("symbol"),
                    layer_digest=ctx_map.get("layer"),
                    source_kind=sk,
                    confidence=occ_conf,
                    rule_id=ctx_map.get("rule"),
                )
            )

        try:
            asset_type = AssetType(crypto.get("assetType", AssetType.ALGORITHM.value))
        except ValueError:
            asset_type = AssetType.ALGORITHM

        try:
            risk_level = RiskLevel(risk_str)
        except ValueError:
            risk_level = RiskLevel.UNKNOWN

        try:
            confidence = Confidence(conf_str)
        except ValueError:
            confidence = Confidence.MEDIUM

        try:
            primitive = Primitive(prim_str) if prim_str else None
        except ValueError:
            primitive = None

        assets.append(
            CryptoAsset(
                bom_ref=str(comp.get("bom-ref", comp.get("name", "unknown"))),
                canonical_id=str(
                    props.get("cbom-scanner:canonical-id", comp.get("name", "unknown"))
                ),
                name=str(comp.get("name", "unknown")),
                asset_type=asset_type,
                primitive=primitive,
                classical_security_level=c_bits,
                nist_quantum_security_level=q_level,
                risk_level=risk_level,
                confidence=confidence,
                occurrences=parsed_occs,
            )
        )
    return assets


def _asset_diff_key(
    asset: CryptoAsset, seen: dict[tuple[str, str], CryptoAsset]
) -> tuple[str, str]:
    base = (asset.asset_type.value, asset.canonical_id)
    if base not in seen:
        return base
    return (asset.asset_type.value, asset.bom_ref)


def _occ_signature(asset: CryptoAsset) -> set[tuple[str, int | None, int | None]]:
    return {(o.location, o.line, o.offset) for o in asset.occurrences}


def diff_cboms(old_bom: dict[str, Any], new_bom: dict[str, Any]) -> dict[str, Any]:
    """Compute added, removed, and changed cryptographic assets between two CBOM dicts."""
    old_assets: dict[tuple[str, str], CryptoAsset] = {}
    for a in assets_from_cyclonedx_dict(old_bom):
        old_assets[_asset_diff_key(a, old_assets)] = a

    new_assets: dict[tuple[str, str], CryptoAsset] = {}
    for a in assets_from_cyclonedx_dict(new_bom):
        new_assets[_asset_diff_key(a, new_assets)] = a

    added = [
        {
            "canonical_id": new_assets[k].canonical_id,
            "asset_type": new_assets[k].asset_type.value,
            "name": new_assets[k].name,
            "risk_level": new_assets[k].risk_level.value,
            "occurrences": len(new_assets[k].occurrences),
        }
        for k in sorted(set(new_assets) - set(old_assets))
    ]
    removed = [
        {
            "canonical_id": old_assets[k].canonical_id,
            "asset_type": old_assets[k].asset_type.value,
            "name": old_assets[k].name,
            "risk_level": old_assets[k].risk_level.value,
            "occurrences": len(old_assets[k].occurrences),
        }
        for k in sorted(set(old_assets) - set(new_assets))
    ]
    changed = []
    for k in sorted(set(old_assets) & set(new_assets)):
        old_a = old_assets[k]
        new_a = new_assets[k]
        if (
            old_a.risk_level != new_a.risk_level
            or old_a.confidence != new_a.confidence
            or len(old_a.occurrences) != len(new_a.occurrences)
            or _occ_signature(old_a) != _occ_signature(new_a)
        ):
            changed.append(
                {
                    "canonical_id": new_a.canonical_id,
                    "asset_type": new_a.asset_type.value,
                    "name": new_a.name,
                    "old_risk": old_a.risk_level.value,
                    "new_risk": new_a.risk_level.value,
                    "old_confidence": old_a.confidence.value,
                    "new_confidence": new_a.confidence.value,
                    "old_occurrences": len(old_a.occurrences),
                    "new_occurrences": len(new_a.occurrences),
                }
            )

    return {"added": added, "removed": removed, "changed": changed}
