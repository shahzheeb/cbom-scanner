"""Markdown report exporter for CBOM scan results and diffs."""

from __future__ import annotations

from typing import Any

from cbom_scanner.models import PolicyEvaluation, ScanResult


def to_markdown(
    result: ScanResult,
    policy_eval: PolicyEvaluation | None = None,
) -> str:
    """Render a ScanResult (and optional PolicyEvaluation) as Markdown."""
    lines: list[str] = [
        f"# CBOM Report: `{result.target}`",
        "",
        f"- **Target Type:** `{result.target_type}`",
        f"- **Scanned At:** `{result.scanned_at}`",
        f"- **Scanner Version:** `{result.scanner_version}`",
        f"- **Unique Cryptographic Assets:** {len(result.assets)}",
        f"- **Breakdown:** Broken: {result.stats.get('broken', 0)} | "
        f"Weak: {result.stats.get('weak', 0)} | "
        f"Quantum-Vulnerable: {result.stats.get('quantum_vulnerable', 0)} | "
        f"Quantum-Safe: {result.stats.get('quantum_safe', 0)}",
        "",
        "## Cryptographic Inventory",
        "",
        "| Asset | Type | Primitive | Classical Bits | NIST Quantum | Risk | Conf. | Occ. |",
        "| --- | --- | --- | ---: | ---: | --- | --- | ---: |",
    ]

    for asset in result.assets:
        prim = asset.primitive.value if asset.primitive else "-"
        cbits = (
            str(asset.classical_security_level)
            if asset.classical_security_level is not None
            else "-"
        )
        qlevel = (
            str(asset.nist_quantum_security_level)
            if asset.nist_quantum_security_level is not None
            else "-"
        )
        lines.append(
            f"| `{asset.name}` | {asset.asset_type.value} | {prim} | {cbits} | {qlevel} | "
            f"**{asset.risk_level.value}** | {asset.confidence.value} | {len(asset.occurrences)} |"
        )

    if policy_eval is not None:
        status = "PASSED" if policy_eval.passed else "FAILED"
        lines.extend(
            [
                "",
                f"## Policy Evaluation (`{policy_eval.policy_name}`): **{status}**",
                "",
                f"- Failures: {policy_eval.fail_count} | Warnings: {policy_eval.warn_count}",
            ]
        )
        if policy_eval.violations:
            lines.extend(
                [
                    "",
                    "| Severity | Rule | Asset | Risk | Occurrences | Description |",
                    "| --- | --- | --- | --- | ---: | --- |",
                ]
            )
            for v in policy_eval.violations:
                lines.append(
                    f"| `{v.severity.value}` | `{v.rule_id}` | `{v.asset_name}` | "
                    f"{v.risk_level.value} | {v.occurrence_count} | {v.description} |"
                )

    lines.extend(["", "## Evidence Details", ""])
    for asset in result.assets:
        lines.append(f"### `{asset.name}` (`{asset.bom_ref}`)")
        if asset.recommendation:
            lines.append(f"- **Recommendation:** {asset.recommendation}")
        for occ in asset.occurrences[:25]:
            loc = f"`{occ.location}`"
            if occ.line is not None:
                loc += f":{occ.line}"
            elif occ.offset is not None:
                loc += f"@0x{occ.offset:x}"
            sym = f" (`{occ.symbol}`)" if occ.symbol else ""
            lines.append(f"- {loc}{sym} — `{occ.source_kind.value}` ({occ.confidence.value})")
        if len(asset.occurrences) > 25:
            lines.append(f"- ... and {len(asset.occurrences) - 25} more occurrences")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def diff_to_markdown(diff_data: dict[str, Any]) -> str:
    """Render a CBOM diff summary as Markdown."""
    lines = [
        "# CBOM Diff Report",
        "",
        f"- **Added:** {len(diff_data['added'])}",
        f"- **Removed:** {len(diff_data['removed'])}",
        f"- **Changed:** {len(diff_data['changed'])}",
        "",
    ]
    for section, title in (("added", "Added Assets"), ("removed", "Removed Assets")):
        items = diff_data[section]
        if items:
            lines.append(f"## {title}")
            for item in items:
                lines.append(
                    f"- `{item['name']}` (`{item['risk_level']}`, "
                    f"occurrences: {item['occurrences']})"
                )
            lines.append("")
    if diff_data["changed"]:
        lines.append("## Changed Assets")
        for item in diff_data["changed"]:
            lines.append(
                f"- `{item['name']}`: risk `{item['old_risk']}` -> `{item['new_risk']}`, "
                f"occurrences {item['old_occurrences']} -> {item['new_occurrences']}"
            )
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
