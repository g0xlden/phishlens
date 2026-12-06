"""Static Jinja2 HTML report and GitHub Pages demo site generator."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from phishlens.detector import analyze_eml_file, defang_value
from phishlens.models import AnalysisReport, IOCType, Verdict
from phishlens.stix import render_stix_json


def _jinja_env() -> Environment:
    env = Environment(
        loader=PackageLoader("phishlens", "templates"),
        autoescape=select_autoescape(["html", "xml"]),
    )
    env.globals["defang_url"] = lambda url: defang_value(IOCType.URL, url)
    return env


def render_html_report(
    report: AnalysisReport,
    *,
    back_link: str | None = None,
    json_link: str | None = None,
    stix_link: str | None = None,
) -> str:
    """Render a self-contained HTML report for a single email analysis."""
    template = _jinja_env().get_template("report.html")
    return template.render(
        report=report,
        back_link=back_link,
        json_link=json_link,
        stix_link=stix_link,
    )


@dataclass(frozen=True)
class _DemoItem:
    report: AnalysisReport
    html_file: str
    json_file: str
    stix_file: str


def build_demo_site(samples_dir: Path, out_dir: Path) -> list[AnalysisReport]:
    """Analyze all .eml files in samples_dir and write a static GitHub Pages site to out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    eml_files = sorted(samples_dir.glob("*.eml"))
    if not eml_files:
        raise FileNotFoundError(f"No .eml files found in {samples_dir}")

    items: list[_DemoItem] = []
    reports: list[AnalysisReport] = []

    for eml_path in eml_files:
        report = analyze_eml_file(eml_path)
        reports.append(report)

        stem = eml_path.stem
        html_name = f"{stem}.html"
        json_name = f"{stem}.json"
        stix_name = f"{stem}.stix.json"

        (out_dir / json_name).write_text(
            json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        (out_dir / stix_name).write_text(
            render_stix_json(report),
            encoding="utf-8",
        )
        (out_dir / html_name).write_text(
            render_html_report(
                report,
                back_link="index.html",
                json_link=json_name,
                stix_link=stix_name,
            ),
            encoding="utf-8",
        )
        items.append(
            _DemoItem(
                report=report,
                html_file=html_name,
                json_file=json_name,
                stix_file=stix_name,
            )
        )

    phishing_count = sum(
        1
        for r in reports
        if r.verdict in (Verdict.LIKELY_PHISHING, Verdict.HIGH_CONFIDENCE_PHISHING)
    )
    suspicious_count = sum(1 for r in reports if r.verdict == Verdict.SUSPICIOUS)
    clean_count = sum(1 for r in reports if r.verdict == Verdict.CLEAN)
    total_iocs = sum(len(r.iocs) for r in reports)

    index_template = _jinja_env().get_template("index.html")
    index_html = index_template.render(
        items=items,
        phishing_count=phishing_count,
        suspicious_count=suspicious_count,
        clean_count=clean_count,
        total_iocs=total_iocs,
        generated_at=datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
    )
    (out_dir / "index.html").write_text(index_html, encoding="utf-8")
    return reports
