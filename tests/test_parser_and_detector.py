"""Tests for EML parsing, phishing detection rules, scoring, and sample emails."""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

from phishlens.detector import analyze_eml_file, analyze_parsed_email, defang_value
from phishlens.models import AuthStatus, IOCType, Verdict
from phishlens.parser import parse_eml_bytes

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


def test_synthetic_samples_verdicts_and_mitre() -> None:
    r1 = analyze_eml_file(SAMPLES_DIR / "01_microsoft365_credential_phish.eml")
    assert r1.verdict == Verdict.HIGH_CONFIDENCE_PHISHING
    assert r1.risk_score >= 75
    tech_ids_1 = {t.id for t in r1.mitre_techniques}
    assert "T1566.002" in tech_ids_1
    assert "T1583.001" in tech_ids_1

    r2 = analyze_eml_file(SAMPLES_DIR / "02_invoice_macro_attachment.eml")
    assert r2.verdict == Verdict.HIGH_CONFIDENCE_PHISHING
    tech_ids_2 = {t.id for t in r2.mitre_techniques}
    assert "T1566.001" in tech_ids_2
    assert "T1036.007" in tech_ids_2
    assert len(r2.email.attachments) == 1
    assert len(r2.email.attachments[0].sha256) == 64

    r3 = analyze_eml_file(SAMPLES_DIR / "03_mercadopago_homograph_phish.eml")
    assert r3.verdict == Verdict.HIGH_CONFIDENCE_PHISHING
    assert any(f.rule_id == "DOM-001" for f in r3.findings)
    assert any(f.rule_id == "URL-002" for f in r3.findings)

    r4 = analyze_eml_file(SAMPLES_DIR / "04_newsletter_suspicious_forwarding.eml")
    assert r4.verdict == Verdict.SUSPICIOUS
    assert 20 <= r4.risk_score < 50

    r5 = analyze_eml_file(SAMPLES_DIR / "05_legitimate_github_notification.eml")
    assert r5.verdict == Verdict.CLEAN
    assert r5.risk_score == 0
    assert r5.findings == []


def test_missing_auth_and_dkim_misalignment() -> None:
    raw = (
        b"From: Billing <billing@acme.example>\r\n"
        b"To: user@company.example\r\n"
        b"Subject: Test\r\n\r\n"
        b"Hello world.\r\n"
    )
    parsed = parse_eml_bytes(raw)
    assert parsed.auth.spf == AuthStatus.MISSING
    report = analyze_parsed_email(parsed)
    assert any(f.rule_id == "AUTH-004" for f in report.findings)

    raw_misaligned = (
        b"From: Billing <billing@acme.example>\r\n"
        b"To: user@company.example\r\n"
        b"Authentication-Results: mx; spf=pass; dkim=pass header.d=other-sender.example; dmarc=pass\r\n"
        b"Subject: Test\r\n\r\n"
        b"Hello world.\r\n"
    )
    report2 = analyze_parsed_email(parse_eml_bytes(raw_misaligned))
    assert any(f.rule_id == "AUTH-005" for f in report2.findings)


def test_display_name_embedded_email_and_obfuscated_links() -> None:
    raw = (
        b'From: "ceo@company.example" <attacker@external.example>\r\n'
        b"To: victim@company.example\r\n"
        b"Authentication-Results: mx; spf=pass; dkim=pass header.d=external.example; dmarc=pass\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"Subject: Urgent\r\n\r\n"
        b'<html><body>'
        b'<form action="https://evil.example/steal"></form>'
        b'<a href="https://trusted.example@evil.example/login">Login</a>'
        b'<a href="javascript:alert(1)">Click</a>'
        b"</body></html>\r\n"
    )
    report = analyze_parsed_email(parse_eml_bytes(raw))
    rule_ids = {f.rule_id for f in report.findings}
    assert "HDR-003" in rule_ids
    assert "URL-005" in rule_ids
    assert "URL-003" in rule_ids


def test_attachment_types_and_sha256() -> None:
    payload = b"synthetic-executable-payload"
    expected_sha = hashlib.sha256(payload).hexdigest()
    b64 = base64.b64encode(payload).decode("ascii")

    raw = (
        "From: Sender <sender@example.com>\r\n"
        "To: victim@example.com\r\n"
        "Authentication-Results: mx; spf=pass; dkim=pass header.d=example.com; dmarc=pass\r\n"
        "MIME-Version: 1.0\r\n"
        'Content-Type: multipart/mixed; boundary="b1"\r\n\r\n'
        "--b1\r\n"
        "Content-Type: text/plain\r\n\r\nSee attached.\r\n"
        "--b1\r\n"
        'Content-Type: application/x-msdownload; name="loader.ps1"\r\n'
        'Content-Disposition: attachment; filename="loader.ps1"\r\n'
        f"Content-Transfer-Encoding: base64\r\n\r\n{b64}\r\n"
        "--b1\r\n"
        'Content-Type: text/html; name="portal.html"\r\n'
        'Content-Disposition: attachment; filename="portal.html"\r\n'
        f"Content-Transfer-Encoding: base64\r\n\r\n{b64}\r\n"
        "--b1\r\n"
        'Content-Type: application/x-msdownload; name="fake.pdf"\r\n'
        'Content-Disposition: attachment; filename="fake.pdf"\r\n'
        f"Content-Transfer-Encoding: base64\r\n\r\n{b64}\r\n"
        "--b1--\r\n"
    ).encode()

    parsed = parse_eml_bytes(raw)
    assert len(parsed.attachments) == 3
    assert all(att.sha256 == expected_sha for att in parsed.attachments)

    report = analyze_parsed_email(parsed)
    rule_ids = {f.rule_id for f in report.findings}
    assert "ATT-002" in rule_ids
    assert "ATT-004" in rule_ids
    assert "ATT-006" in rule_ids


def test_defang_value() -> None:
    assert defang_value(IOCType.URL, "https://evil.xyz/login") == "hxxps://evil[.]xyz/login"
    assert defang_value(IOCType.DOMAIN, "evil.xyz") == "evil[.]xyz"
    assert defang_value(IOCType.IP, "198.51.100.1") == "198[.]51[.]100[.]1"
    assert defang_value(IOCType.EMAIL, "a@b.com") == "a[@]b[.]com"
