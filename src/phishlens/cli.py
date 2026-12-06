"""Typer + Rich CLI for PhishLens."""

from __future__ import annotations

import json
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from phishlens import __version__
from phishlens.detector import analyze_eml_file
from phishlens.models import AnalysisReport, AuthStatus, Severity, Verdict
from phishlens.report import build_demo_site, render_html_report
from phishlens.stix import render_stix_json

app = typer.Typer(
    name="phishlens",
    help="Offline phishing email analyzer with MITRE ATT&CK mapping, HTML reports, and STIX 2.1 export.",
    no_args_is_help=True,
)


class OutputFormat(StrEnum):
    TERMINAL = "terminal"
    JSON = "json"
    HTML = "html"
    STIX = "stix"


def _verdict_style(verdict: Verdict) -> str:
    return {
        Verdict.CLEAN: "bold green",
        Verdict.SUSPICIOUS: "bold yellow",
        Verdict.LIKELY_PHISHING: "bold orange3",
        Verdict.HIGH_CONFIDENCE_PHISHING: "bold red",
    }[verdict]


def _severity_style(sev: Severity) -> str:
    return {
        Severity.INFO: "dim",
        Severity.LOW: "cyan",
        Severity.MEDIUM: "yellow",
        Severity.HIGH: "orange3",
        Severity.CRITICAL: "bold red",
    }[sev]


def _auth_style(status: AuthStatus) -> str:
    if status == AuthStatus.PASS:
        return "bold green"
    if status == AuthStatus.FAIL:
        return "bold red"
    if status in (AuthStatus.SOFTFAIL, AuthStatus.NEUTRAL, AuthStatus.TEMPERROR, AuthStatus.PERMERROR):
        return "yellow"
    return "dim"


def render_terminal(report: AnalysisReport, console: Console) -> None:
    """Render an AnalysisReport to the terminal using Rich tables and panels."""
    verdict_text = Text()
    verdict_text.append(f"Verdict: {report.verdict.value}  ", style=_verdict_style(report.verdict))
    verdict_text.append(f"Risk Score: {report.risk_score}/100\n", style="bold white")
    verdict_text.append(f"File: {report.source_file}\n", style="dim")
    verdict_text.append(f"Subject: {report.email.subject}\n")
    from_str = report.email.from_addr.address if report.email.from_addr else "(none)"
    reply_str = report.email.reply_to.address if report.email.reply_to else "(not set)"
    ret_str = report.email.return_path.address if report.email.return_path else "(not set)"
    verdict_text.append(f"From: {from_str}  |  Reply-To: {reply_str}  |  Return-Path: {ret_str}\n")

    auth = report.email.auth
    verdict_text.append("Auth: SPF=")
    verdict_text.append(auth.spf.value, style=_auth_style(auth.spf))
    verdict_text.append("  DKIM=")
    verdict_text.append(auth.dkim.value, style=_auth_style(auth.dkim))
    verdict_text.append("  DMARC=")
    verdict_text.append(auth.dmarc.value, style=_auth_style(auth.dmarc))

    if report.mitre_techniques:
        tech_ids = ", ".join(t.id for t in report.mitre_techniques)
        verdict_text.append(f"\nMITRE ATT&CK: {tech_ids}", style="bold cyan")

    console.print(Panel(verdict_text, title="PhishLens Offline Analysis", expand=False))

    if report.findings:
        findings_table = Table(title="Detection Findings", show_lines=True)
        findings_table.add_column("Rule", style="bold")
        findings_table.add_column("Severity")
        findings_table.add_column("Score", justify="right")
        findings_table.add_column("Reason & Evidence")
        findings_table.add_column("ATT&CK", style="cyan")

        for f in report.findings:
            mitre_str = "\n".join(t.id for t in f.mitre_attack) or "-"
            findings_table.add_row(
                f.rule_id,
                Text(f.severity.value.upper(), style=_severity_style(f.severity)),
                f"+{f.score}",
                (
                    f"[bold]{escape(f.title)}[/bold]\n"
                    f"{escape(f.explanation)}\n"
                    f"[dim]{escape(f.evidence)}[/dim]"
                ),
                mitre_str,
            )
        console.print(findings_table)
    else:
        console.print("[green]No phishing indicators detected.[/green]")

    if report.email.attachments:
        att_table = Table(title="Attachments")
        att_table.add_column("Filename")
        att_table.add_column("MIME")
        att_table.add_column("Size", justify="right")
        att_table.add_column("SHA-256", style="dim")
        for att in report.email.attachments:
            att_table.add_row(
                escape(att.filename),
                escape(att.content_type),
                f"{att.size_bytes} B",
                att.sha256,
            )
        console.print(att_table)

    if report.iocs:
        ioc_table = Table(title="Extracted IOCs (Defanged)")
        ioc_table.add_column("Type", style="bold")
        ioc_table.add_column("Defanged Value")
        ioc_table.add_column("Context", style="dim")
        for ioc in report.iocs:
            ioc_table.add_row(ioc.kind.value, escape(ioc.defanged), escape(ioc.context))
        console.print(ioc_table)


@app.command()
def analyze(
    eml_path: Annotated[
        Path,
        typer.Argument(exists=True, file_okay=True, dir_okay=False, readable=True, help="Path to .eml file"),
    ],
    format_: Annotated[
        OutputFormat,
        typer.Option("--format", "-f", help="Primary stdout output format: terminal, json, html, or stix."),
    ] = OutputFormat.TERMINAL,
    json_out: Annotated[
        Path | None,
        typer.Option("--json-out", help="Write JSON report to this file."),
    ] = None,
    html_out: Annotated[
        Path | None,
        typer.Option("--html-out", help="Write static HTML report to this file."),
    ] = None,
    stix_out: Annotated[
        Path | None,
        typer.Option("--stix-out", help="Write STIX 2.1 IOC bundle to this file."),
    ] = None,
    fail_on_score: Annotated[
        int | None,
        typer.Option("--fail-on-score", min=0, max=100, help="Exit with code 2 if risk score >= threshold."),
    ] = None,
) -> None:
    """Analyze an .eml email file completely offline."""
    report = analyze_eml_file(eml_path)

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(
            json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    if html_out is not None:
        html_out.parent.mkdir(parents=True, exist_ok=True)
        html_out.write_text(render_html_report(report), encoding="utf-8")
    if stix_out is not None:
        stix_out.parent.mkdir(parents=True, exist_ok=True)
        stix_out.write_text(render_stix_json(report), encoding="utf-8")

    if format_ == OutputFormat.JSON:
        typer.echo(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
    elif format_ == OutputFormat.HTML:
        typer.echo(render_html_report(report))
    elif format_ == OutputFormat.STIX:
        typer.echo(render_stix_json(report), nl=False)
    else:
        render_terminal(report, Console())

    if fail_on_score is not None and report.risk_score >= fail_on_score:
        raise typer.Exit(code=2)


@app.command("build-site")
def build_site(
    samples_dir: Annotated[
        Path,
        typer.Argument(exists=True, file_okay=False, dir_okay=True, help="Directory with .eml samples"),
    ],
    out_dir: Annotated[
        Path,
        typer.Option("--out-dir", "-o", help="Output directory for the static HTML demo site."),
    ] = Path("site"),
) -> None:
    """Analyze a directory of .eml samples and generate a static GitHub Pages showcase."""
    reports = build_demo_site(samples_dir, out_dir)
    console = Console()
    console.print(f"[green]Built static site in {out_dir} ({len(reports)} sample(s)).[/green]")


@app.command()
def version() -> None:
    """Print the PhishLens version."""
    typer.echo(f"phishlens {__version__}")


if __name__ == "__main__":
    app()
