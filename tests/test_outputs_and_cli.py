"""Tests for STIX 2.1 export, HTML report rendering, demo builder, and Typer CLI."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from phishlens.cli import app
from phishlens.detector import analyze_eml_file
from phishlens.report import build_demo_site, render_html_report
from phishlens.stix import build_stix_bundle

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"
runner = CliRunner()


def test_stix_bundle_schema_and_patterns() -> None:
    report = analyze_eml_file(SAMPLES_DIR / "02_invoice_macro_attachment.eml")
    bundle = build_stix_bundle(report)

    assert bundle["type"] == "bundle"
    assert bundle["id"].startswith("bundle--")
    assert len(bundle["objects"]) == len(report.iocs)

    patterns = [obj["pattern"] for obj in bundle["objects"]]
    assert any(p.startswith("[ipv4-addr:value = '") for p in patterns)
    assert any(p.startswith("[domain-name:value = '") for p in patterns)
    assert any(p.startswith("[email-addr:value = '") for p in patterns)
    assert any(p.startswith("[file:hashes.'SHA-256' = '") for p in patterns)

    for obj in bundle["objects"]:
        assert obj["type"] == "indicator"
        assert obj["spec_version"] == "2.1"
        assert obj["pattern_type"] == "stix"
        assert obj["pattern_version"] == "2.1"
        assert "phishlens" in obj["labels"]
    assert any(
        obj["indicator_types"] == ["malicious-activity"] and "external_references" in obj
        for obj in bundle["objects"]
    )


def test_html_report_and_demo_site(tmp_path: Path) -> None:
    report = analyze_eml_file(SAMPLES_DIR / "01_microsoft365_credential_phish.eml")
    html = render_html_report(report)
    assert "PhishLens Analysis Report" in html
    assert "T1566.002" in html
    assert "hxxps://" in html

    reports = build_demo_site(SAMPLES_DIR, tmp_path)
    assert len(reports) == 5
    assert (tmp_path / "index.html").is_file()
    assert (tmp_path / "01_microsoft365_credential_phish.html").is_file()
    assert (tmp_path / "01_microsoft365_credential_phish.json").is_file()
    assert (tmp_path / "01_microsoft365_credential_phish.stix.json").is_file()


def test_cli_analyze_outputs_and_threshold(tmp_path: Path) -> None:
    eml = SAMPLES_DIR / "01_microsoft365_credential_phish.eml"
    json_out = tmp_path / "out.json"
    html_out = tmp_path / "out.html"
    stix_out = tmp_path / "out.stix.json"

    res = runner.invoke(
        app,
        [
            "analyze",
            str(eml),
            "--json-out",
            str(json_out),
            "--html-out",
            str(html_out),
            "--stix-out",
            str(stix_out),
        ],
    )
    assert res.exit_code == 0
    assert "HIGH_CONFIDENCE_PHISHING" in res.stdout
    assert json.loads(json_out.read_text(encoding="utf-8"))["verdict"] == "HIGH_CONFIDENCE_PHISHING"
    assert "PhishLens Analysis Report" in html_out.read_text(encoding="utf-8")
    assert json.loads(stix_out.read_text(encoding="utf-8"))["type"] == "bundle"

    # --format json / stix / html
    res_json = runner.invoke(app, ["analyze", str(eml), "--format", "json"])
    assert res_json.exit_code == 0
    assert json.loads(res_json.stdout)["risk_score"] >= 75

    res_stix = runner.invoke(app, ["analyze", str(eml), "--format", "stix"])
    assert res_stix.exit_code == 0
    assert json.loads(res_stix.stdout)["type"] == "bundle"

    res_fail = runner.invoke(app, ["analyze", str(eml), "--format", "json", "--fail-on-score", "50"])
    assert res_fail.exit_code == 2

    res_ver = runner.invoke(app, ["version"])
    assert res_ver.exit_code == 0
    assert "phishlens" in res_ver.stdout


def test_cli_build_site(tmp_path: Path) -> None:
    out_dir = tmp_path / "site"
    res = runner.invoke(app, ["build-site", str(SAMPLES_DIR), "--out-dir", str(out_dir)])
    assert res.exit_code == 0
    assert (out_dir / "index.html").is_file()
