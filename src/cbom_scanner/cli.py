"""Typer CLI entrypoint for cbom-scanner."""

from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from cbom_scanner import __version__
from cbom_scanner.exporters.cyclonedx import to_cyclonedx_json, validate_cyclonedx_cbom
from cbom_scanner.exporters.markdown import diff_to_markdown, to_markdown
from cbom_scanner.exporters.sarif import to_sarif_json
from cbom_scanner.exporters.terminal import (
    render_diff_table,
    render_policy_evaluation,
    render_scan_table,
)
from cbom_scanner.models import PolicyEvaluation, RiskLevel
from cbom_scanner.orchestrator import ScanOrchestrator
from cbom_scanner.policy import (
    assets_from_cyclonedx_dict,
    diff_cboms,
    evaluate_policy,
    resolve_policy,
)
from cbom_scanner.rules_loader import load_rules

app = typer.Typer(
    name="cbom-scanner",
    help=(
        "Hybrid Cryptography Bill of Materials (CBOM) scanner for source code, "
        "dependencies, binaries, certs, and OCI containers."
    ),
    no_args_is_help=True,
)
rules_app = typer.Typer(help="Inspect loaded detection rules and policy presets.")
app.add_typer(rules_app, name="rules")

console = Console()
err_console = Console(stderr=True)


class OutputFormat(StrEnum):
    """Supported scan output formats."""

    CBOM = "cbom"
    SARIF = "sarif"
    MARKDOWN = "markdown"
    TABLE = "table"


class DiffFormat(StrEnum):
    """Supported diff output formats."""

    TABLE = "table"
    JSON = "json"
    MARKDOWN = "markdown"


@app.command()
def version() -> None:
    """Print cbom-scanner version."""
    typer.echo(f"cbom-scanner {__version__}")


@app.command()
def scan(
    target: Annotated[
        str,
        typer.Argument(help="Directory, file, binary, OCI/Docker tarball, or image ref."),
    ],
    output_format: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Output format.")
    ] = OutputFormat.CBOM,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write output to file instead of stdout.")
    ] = None,
    policy: Annotated[
        str | None, typer.Option("--policy", "-p", help="Policy preset name or YAML file path.")
    ] = None,
    fail_on: Annotated[
        list[RiskLevel] | None,
        typer.Option("--fail-on", help="Fail CI (exit code 2) if any asset has this risk level."),
    ] = None,
    exclude: Annotated[
        list[str] | None, typer.Option("--exclude", "-e", help="Glob pattern(s) to exclude.")
    ] = None,
    rules_dir: Annotated[
        Path | None, typer.Option("--rules-dir", help="Additional custom YAML rules directory.")
    ] = None,
    no_pull: Annotated[
        bool, typer.Option("--no-pull", help="Disable pulling remote container images.")
    ] = False,
) -> None:
    """Scan a repository, binary, certificate, or container image and emit a CBOM."""
    orchestrator = ScanOrchestrator(custom_rules_dir=rules_dir)
    result = orchestrator.scan(target, excludes=exclude, allow_pull=not no_pull)

    for err in result.errors:
        err_console.print(f"[bold red]Error:[/bold red] {err}")

    policy_eval: PolicyEvaluation | None = None
    if policy or fail_on:
        pol_cfg = (
            resolve_policy(policy, orchestrator.rules)
            if policy
            else resolve_policy("baseline", orchestrator.rules)
        )
        policy_eval = evaluate_policy(result.assets, pol_cfg, fail_on_levels=fail_on)

    if output_format == OutputFormat.TABLE:
        render_scan_table(result, console, policy_eval=policy_eval)
    else:
        if output_format == OutputFormat.CBOM:
            rendered = to_cyclonedx_json(result)
        elif output_format == OutputFormat.SARIF:
            rendered = to_sarif_json(result)
        else:
            rendered = to_markdown(result, policy_eval=policy_eval)

        if output is not None:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered, encoding="utf-8")
            err_console.print(f"Wrote {output_format.value} output to {output}")
        else:
            typer.echo(rendered)

        if policy_eval is not None and not policy_eval.passed:
            render_policy_evaluation(policy_eval, err_console)

    if result.errors and not result.assets:
        raise typer.Exit(code=1)
    if policy_eval is not None and not policy_eval.passed:
        raise typer.Exit(code=2)


@app.command()
def check(
    cbom_file: Annotated[
        Path,
        typer.Argument(help="Path to an existing CycloneDX 1.6 CBOM JSON file."),
    ],
    policy: Annotated[
        str, typer.Option("--policy", "-p", help="Policy preset name or YAML file path.")
    ] = "baseline",
    fail_on: Annotated[
        list[RiskLevel] | None,
        typer.Option("--fail-on", help="Fail CI if any asset matches these risk levels."),
    ] = None,
) -> None:
    """Evaluate an existing CycloneDX CBOM JSON against a policy."""
    if not cbom_file.is_file():
        err_console.print(f"[bold red]Error:[/bold red] File not found: {cbom_file}")
        raise typer.Exit(code=1)

    bom = json.loads(cbom_file.read_text(encoding="utf-8"))
    assets = assets_from_cyclonedx_dict(bom)
    rules = load_rules()
    pol_cfg = resolve_policy(policy, rules)
    policy_eval = evaluate_policy(assets, pol_cfg, fail_on_levels=fail_on)
    render_policy_evaluation(policy_eval, console)
    if not policy_eval.passed:
        raise typer.Exit(code=2)


@app.command()
def validate(
    cbom_file: Annotated[Path, typer.Argument(help="Path to a CycloneDX 1.6 CBOM JSON file.")],
) -> None:
    """Validate a CBOM JSON file against the bundled CycloneDX 1.6 JSON Schema."""
    if not cbom_file.is_file():
        err_console.print(f"[bold red]Error:[/bold red] File not found: {cbom_file}")
        raise typer.Exit(code=1)

    bom = json.loads(cbom_file.read_text(encoding="utf-8"))
    errors = validate_cyclonedx_cbom(bom)
    if errors:
        err_console.print(
            f"[bold red]Schema validation failed ({len(errors)} error(s)):[/bold red]"
        )
        for e in errors[:20]:
            err_console.print(f"  - {e}")
        raise typer.Exit(code=1)
    console.print(f"[bold green]Valid CycloneDX 1.6 CBOM:[/bold green] {cbom_file}")


@app.command()
def diff(
    old_cbom: Annotated[Path, typer.Argument(help="Baseline CBOM JSON file.")],
    new_cbom: Annotated[Path, typer.Argument(help="Updated CBOM JSON file.")],
    output_format: Annotated[
        DiffFormat, typer.Option("--format", "-f", help="Diff output format.")
    ] = DiffFormat.TABLE,
) -> None:
    """Compare two CycloneDX CBOM JSON files to track cryptographic & PQC changes."""
    old_data = json.loads(old_cbom.read_text(encoding="utf-8"))
    new_data = json.loads(new_cbom.read_text(encoding="utf-8"))
    diff_data = diff_cboms(old_data, new_data)

    if output_format == DiffFormat.JSON:
        typer.echo(json.dumps(diff_data, indent=2))
    elif output_format == DiffFormat.MARKDOWN:
        typer.echo(diff_to_markdown(diff_data))
    else:
        render_diff_table(diff_data, console)


@rules_app.command("list")
def rules_list(
    rules_dir: Annotated[
        Path | None, typer.Option("--rules-dir", help="Additional custom YAML rules directory.")
    ] = None,
) -> None:
    """List loaded source, dependency, and binary detection rules."""
    bundle = load_rules(rules_dir)
    table = Table(title="Loaded Source AST Rules")
    table.add_column("Language")
    table.add_column("Rule ID")
    table.add_column("Algorithm")
    table.add_column("Confidence")
    for lang, items in sorted(bundle.source_rules.items()):
        for r in items:
            table.add_row(lang, r.id, r.algorithm, r.confidence.value)
    console.print(table)
    console.print(
        f"Catalog algorithms: {len(bundle.algorithms)} | "
        f"Binary symbols: {len(bundle.binary_signatures.symbols)} | "
        f"Binary OIDs: {len(bundle.binary_signatures.oids)} | "
        f"Policies: {', '.join(sorted(bundle.policies))}"
    )


@rules_app.command("policies")
def rules_policies() -> None:
    """List available built-in policy presets."""
    bundle = load_rules()
    table = Table(title="Built-in Policy Presets")
    table.add_column("Name", style="bold")
    table.add_column("Rules")
    table.add_column("Description")
    for name, pol in sorted(bundle.policies.items()):
        table.add_row(name, str(len(pol.rules)), pol.description)
    console.print(table)
