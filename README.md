# PhishLens

[![CI](https://github.com/g0xlden/phishlens/actions/workflows/ci.yml/badge.svg)](https://github.com/g0xlden/phishlens/actions/workflows/ci.yml)
[![GitHub Pages Demo](https://img.shields.io/badge/demo-GitHub%20Pages-0ea5e9)](https://g0xlden.github.io/phishlens/)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**PhishLens** is a 100% offline phishing email analyzer CLI built for SOC triage. It inspects raw `.eml` files using only the Python standard library for parsing—making zero network requests, never opening links, and never executing attachments—then outputs an explainable risk score (0–100), MITRE ATT&CK technique mappings, static HTML reports, JSON, and **STIX 2.1 IOC bundles** ready to feed into [ThreatPulse-IOC](https://github.com/g0xlden/threatpulse-ioc) or any SIEM/TIP.

Live static demo (5 synthetic `.eml` samples): **[https://g0xlden.github.io/phishlens/](https://g0xlden.github.io/phishlens/)**

---

## Features

- **100% Offline Parsing**: Uses Python stdlib (`email`, `html.parser`, `urllib.parse`, `hashlib`, `ipaddress`, `unicodedata`) with zero external API keys or network calls ($0 cost).
- **Email Authentication Inspection**: Reads `Authentication-Results`, `ARC-Authentication-Results`, `Received-SPF`, and `DKIM-Signature` headers to flag SPF/DKIM/DMARC failures, missing auth headers, and `From` vs DKIM `d=` misalignment.
- **Header Spoofing Detection**: Flags `From` vs `Reply-To` and `From` vs `Return-Path` domain mismatches, plus display-name spoofing (embedded foreign emails or brand impersonation).
- **Deceptive Link Analysis**: Detects visible anchor text vs actual `href` domain mismatches, raw IP-literal URLs, `@` userinfo obfuscation, `javascript:`/`data:` URIs, embedded `<form action>` credential stealers, punycode (`xn--`) IDN links, URL shorteners, and high-risk TLDs.
- **Brand Lookalike & Homograph Detection**: Offline detection of IDN/Cyrillic homographs, leetspeak/visual confusables (`rnicrosoft`, `paypa1`), combo-squatting (`mercadopago-alerta.click`), and Damerau-Levenshtein typosquatting across 25+ global and LATAM brands.
- **Risky Attachment Analysis + SHA-256**: Computes offline SHA-256 hashes and flags double extensions (`Factura.pdf.xlsm`), executables/scripts (`.exe`, `.ps1`, `.js`, `.lnk`, `.iso`), macro-enabled Office files (`.docm`, `.xlsm`, `.pptm`), HTML/SVG smuggling, archives, and MIME-type mismatches.
- **Explainable Risk Score & MITRE ATT&CK Mapping**: Every finding adds a transparent score with evidence and maps to MITRE ATT&CK (`T1566`, `T1566.001`, `T1566.002`, `T1583.001`, `T1036.007`, `T1204.002`, `T1027.006`).
- **Four Output Formats**: Rich terminal tables, JSON, self-contained offline HTML reports (Jinja2, zero CDN), and STIX 2.1 bundles.

---

## Quickstart

```bash
git clone https://github.com/g0xlden/phishlens.git
cd phishlens
python3.11 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
```

### Analyze a single `.eml` file

```bash
# Rich terminal report (default)
phishlens analyze samples/01_microsoft365_credential_phish.eml

# Export JSON, static HTML report, and STIX 2.1 bundle simultaneously
phishlens analyze samples/02_invoice_macro_attachment.eml \
  --json-out report.json \
  --html-out report.html \
  --stix-out iocs.stix.json

# Stream JSON or STIX 2.1 directly to stdout (CI / pipeline friendly)
phishlens analyze samples/03_mercadopago_homograph_phish.eml --format stix

# Fail with exit code 2 when risk score >= 50
phishlens analyze samples/01_microsoft365_credential_phish.eml --fail-on-score 50
```

### Build the static GitHub Pages showcase locally

```bash
phishlens build-site samples --out-dir site
# Open site/index.html in your browser
```

---

## Detection Rules & MITRE ATT&CK Mapping

| Rule ID | Category | Signal | MITRE ATT&CK |
| --- | --- | --- | --- |
| `AUTH-001` | Authentication | SPF `fail` / `softfail` / error | `T1566` |
| `AUTH-002` | Authentication | DKIM `fail` | `T1566` |
| `AUTH-003` | Authentication | DMARC `fail` | `T1566` |
| `AUTH-004` | Authentication | Missing SPF, DKIM, and DMARC headers | `T1566` |
| `AUTH-005` | Authentication | DKIM `d=` domain misaligned with `From` | `T1566` |
| `HDR-001` | Headers | `From` vs `Reply-To` domain mismatch | `T1566` |
| `HDR-002` | Headers | `From` vs `Return-Path` domain mismatch | `T1566` |
| `HDR-003` | Headers | Display-name email or brand spoofing | `T1566` |
| `URL-001` | Links | Visible anchor text domain differs from `href` | `T1566.002` |
| `URL-002` | Links | Raw IP-literal URL | `T1566.002` |
| `URL-003` | Links | `@` userinfo obfuscation, punycode IDN, or `javascript:`/`data:` URI | `T1566.002`, `T1583.001` |
| `URL-004` | Links | URL shortener or high-risk TLD | `T1566.002` |
| `URL-005` | Links | Embedded HTML `<form action>` posting externally | `T1566.002` |
| `DOM-001` | Domains | Brand lookalike, homograph, combo-squatting, or typosquatting | `T1583.001`, `T1566.002` |
| `ATT-001` | Attachments | Double file extension (e.g., `.pdf.xlsm`, `.pdf.exe`) | `T1566.001`, `T1036.007`, `T1204.002` |
| `ATT-002` | Attachments | Executable or script attachment | `T1566.001`, `T1204.002` |
| `ATT-003` | Attachments | Macro-enabled Office attachment | `T1566.001`, `T1204.002` |
| `ATT-004` | Attachments | HTML / SVG smuggling attachment | `T1566.001`, `T1027.006` |
| `ATT-005` | Attachments | Compressed archive attachment | `T1566.001` |
| `ATT-006` | Attachments | MIME `Content-Type` mismatch vs file extension | `T1566.001`, `T1036` |

---

## Connecting PhishLens with ThreatPulse-IOC (STIX 2.1)

Every analyzed email can export a standard STIX 2.1 bundle (`type: "bundle"`, `spec_version: "2.1"`) containing `indicator` objects for extracted IPs (`ipv4-addr` / `ipv6-addr`), domains (`domain-name`), URLs (`url`), email addresses (`email-addr`), and attachment hashes (`file:hashes.'SHA-256'`), tagged with MITRE ATT&CK `external_references`.

This matches the STIX 2.1 indicator schema used by [ThreatPulse-IOC](https://github.com/g0xlden/threatpulse-ioc), enabling an end-to-end SOC triage pipeline:

1. **Triage offline** with `phishlens analyze mail.eml --stix-out iocs.stix.json --html-out report.html`.
2. **Enrich or correlate** extracted IPs/domains/URLs against ThreatPulse-IOC feeds or import the STIX 2.1 bundle into a TIP/SIEM.

---

## Included Synthetic Samples

All 5 `.eml` files in `samples/` are 100% synthetic (using RFC 5737 documentation IPs and benign placeholder attachment bytes):

1. `01_microsoft365_credential_phish.eml` — Microsoft 365 lookalike (`rnicrosoft-alerts.xyz`), SPF/DKIM/DMARC fail, mismatched link text vs `href` (`HIGH_CONFIDENCE_PHISHING`, 100/100).
2. `02_invoice_macro_attachment.eml` — Fake invoice with double-extension macro attachment (`Factura_AFIP_2026.pdf.xlsm`) and SHA-256 hash (`HIGH_CONFIDENCE_PHISHING`, 95/100).
3. `03_mercadopago_homograph_phish.eml` — Mercado Pago IDN Cyrillic homograph (`xn--mercadopag-nvi.click`), mismatched link, and IP-literal fallback (`HIGH_CONFIDENCE_PHISHING`, 100/100).
4. `04_newsletter_suspicious_forwarding.eml` — Borderline forwarded newsletter with SPF softfail, Reply-To mismatch, and `bit.ly` shortener (`SUSPICIOUS`, 35/100).
5. `05_legitimate_github_notification.eml` — Legitimate GitHub notification with SPF/DKIM/DMARC pass and aligned links (`CLEAN`, 0/100).

---

## Development & Testing

```bash
ruff check .
pytest --cov=phishlens --cov-report=term-missing
sh samples/build_demo.sh
```

For a Spanish-language architectural and SOC learning guide, see [`APRENDIZAJE_Y_ARQUITECTURA.md`](APRENDIZAJE_Y_ARQUITECTURA.md).
