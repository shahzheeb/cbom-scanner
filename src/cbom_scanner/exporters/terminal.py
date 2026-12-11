"""Rich terminal output helpers for scan tables, policy checks, and diffs."""

from __future__ import annotations

from typing import Any

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from cbom_scanner.models import PolicyEvaluation, PolicySeverity, RiskLevel, ScanResult

_RISK_STYLE: dict[RiskLevel, str] = {
    RiskLevel.BROKEN: "bold red",
    RiskLevel.WEAK: "yellow",
    RiskLevel.QUANTUM_VULNERABLE: "cyan",
    RiskLevel.QUANTUM_SAFE: "green",
    RiskLevel.UNKNOWN: "dim",
}

_POLICY_SEV_STYLE: dict[PolicySeverity, str] = {
    PolicySeverity.FAIL: "bold red",
    PolicySeverity.WARN: "yellow",
    PolicySeverity.INFO: "cyan",
}


def render_scan_table(
    result: ScanResult,
    console: Console,
    policy_eval: PolicyEvaluation | None = None,
) -> None:
    """Print a Rich summary table of discovered cryptographic assets."""
    table = Table(
        title=f"CBOM Inventory — {escape(result.target)} ({escape(result.target_type)})",
        show_lines=False,
    )
    table.add_column("Asset", style="bold")
    table.add_column("Type")
    table.add_column("Primitive")
    table.add_column("Bits", justify="right")
    table.add_column("NIST PQC", justify="right")
    table.add_column("Risk")
    table.add_column("Conf.")
    table.add_column("Occ.", justify="right")
    table.add_column("Sample Location", overflow="fold")

    for asset in result.assets:
        style = _RISK_STYLE.get(asset.risk_level, "")
        sample_loc = "-"
        if asset.occurrences:
            occ = asset.occurrences[0]
            sample_loc = occ.location
            if occ.line is not None:
                sample_loc = f"{sample_loc}:{occ.line}"
            elif occ.offset is not None:
                sample_loc = f"{sample_loc}@0x{occ.offset:x}"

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
        table.add_row(
            escape(asset.name),
            asset.asset_type.value,
            asset.primitive.value if asset.primitive else "-",
            cbits,
            qlevel,
            f"[{style}]{asset.risk_level.value}[/{style}]",
            asset.confidence.value,
            str(len(asset.occurrences)),
            escape(sample_loc),
        )

    console.print(table)
    console.print(
        f"Summary: {len(result.assets)} unique assets | "
        f"[red]broken={result.stats.get('broken', 0)}[/red] "
        f"[yellow]weak={result.stats.get('weak', 0)}[/yellow] "
        f"[cyan]quantum_vulnerable={result.stats.get('quantum_vulnerable', 0)}[/cyan] "
        f"[green]quantum_safe={result.stats.get('quantum_safe', 0)}[/green] "
        f"[dim]unknown={result.stats.get('unknown', 0)}[/dim]"
    )

    if policy_eval is not None:
        render_policy_evaluation(policy_eval, console)


def render_policy_evaluation(policy_eval: PolicyEvaluation, console: Console) -> None:
    """Print policy violations and pass/fail status."""
    status = (
        "[bold green]PASSED[/bold green]" if policy_eval.passed else "[bold red]FAILED[/bold red]"
    )
    console.print(f"\nPolicy '{escape(policy_eval.policy_name)}': {status}")
    if not policy_eval.violations:
        return

    ptable = Table(title="Policy Findings")
    ptable.add_column("Severity")
    ptable.add_column("Rule")
    ptable.add_column("Asset")
    ptable.add_column("Risk")
    ptable.add_column("Description")
    for v in policy_eval.violations:
        sev_style = _POLICY_SEV_STYLE.get(v.severity, "dim")
        ptable.add_row(
            f"[{sev_style}]{v.severity.value}[/{sev_style}]",
            escape(v.rule_id),
            escape(v.asset_name),
            v.risk_level.value,
            escape(v.description),
        )
    console.print(ptable)


def render_diff_table(diff_data: dict[str, Any], console: Console) -> None:
    """Print a Rich table summarizing CBOM differences."""
    table = Table(title="CBOM Diff Summary")
    table.add_column("Change")
    table.add_column("Asset")
    table.add_column("Risk")
    table.add_column("Occurrences")

    for item in diff_data["added"]:
        table.add_row(
            "[green]+ added[/green]",
            escape(str(item["name"])),
            str(item["risk_level"]),
            str(item["occurrences"]),
        )
    for item in diff_data["removed"]:
        table.add_row(
            "[red]- removed[/red]",
            escape(str(item["name"])),
            str(item["risk_level"]),
            str(item["occurrences"]),
        )
    for item in diff_data["changed"]:
        table.add_row(
            "[yellow]~ changed[/yellow]",
            escape(str(item["name"])),
            f"{item['old_risk']} -> {item['new_risk']}",
            f"{item['old_occurrences']} -> {item['new_occurrences']}",
        )
    console.print(table)
