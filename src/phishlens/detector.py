"""Phishing detection engine, risk scoring, MITRE ATT&CK mapping, and IOC extraction."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlparse

from phishlens.brands import (
    detect_brand_in_display_name,
    detect_brand_lookalike,
    is_official_domain,
    registrable_domain,
)
from phishlens.models import (
    IOC,
    AnalysisReport,
    AuthStatus,
    Finding,
    IOCType,
    MitreTechnique,
    ParsedEmail,
    Severity,
    Verdict,
)
from phishlens.parser import parse_eml_file

SCHEMA_VERSION = "1.0"

MITRE_CATALOG: dict[str, MitreTechnique] = {
    "T1566": MitreTechnique(
        id="T1566",
        name="Phishing",
        tactic="Initial Access",
        url="https://attack.mitre.org/techniques/T1566/",
    ),
    "T1566.001": MitreTechnique(
        id="T1566.001",
        name="Phishing: Spearphishing Attachment",
        tactic="Initial Access",
        url="https://attack.mitre.org/techniques/T1566/001/",
    ),
    "T1566.002": MitreTechnique(
        id="T1566.002",
        name="Phishing: Spearphishing Link",
        tactic="Initial Access",
        url="https://attack.mitre.org/techniques/T1566/002/",
    ),
    "T1583.001": MitreTechnique(
        id="T1583.001",
        name="Acquire Infrastructure: Domains",
        tactic="Resource Development",
        url="https://attack.mitre.org/techniques/T1583/001/",
    ),
    "T1036.007": MitreTechnique(
        id="T1036.007",
        name="Masquerading: Double File Extension",
        tactic="Defense Evasion",
        url="https://attack.mitre.org/techniques/T1036/007/",
    ),
    "T1036": MitreTechnique(
        id="T1036",
        name="Masquerading",
        tactic="Defense Evasion",
        url="https://attack.mitre.org/techniques/T1036/",
    ),
    "T1204.002": MitreTechnique(
        id="T1204.002",
        name="User Execution: Malicious File",
        tactic="Execution",
        url="https://attack.mitre.org/techniques/T1204/002/",
    ),
    "T1027.006": MitreTechnique(
        id="T1027.006",
        name="Obfuscated Files or Information: HTML Smuggling",
        tactic="Defense Evasion",
        url="https://attack.mitre.org/techniques/T1027/006/",
    ),
}

URL_SHORTENERS: set[str] = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rebrand.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
}

HIGH_RISK_TLDS: set[str] = {
    ".xyz",
    ".top",
    ".click",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".zip",
    ".mov",
    ".work",
    ".support",
    ".loan",
    ".buzz",
    ".icu",
}

FILE_EXT_NOT_TLDS: set[str] = {
    "pdf",
    "doc",
    "docx",
    "xls",
    "xlsx",
    "xlsm",
    "docm",
    "ppt",
    "pptx",
    "txt",
    "csv",
    "rtf",
    "zip",
    "rar",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "svg",
    "html",
    "htm",
    "eml",
    "exe",
    "ps1",
    "js",
}

ANCHOR_URL_REGEX = re.compile(
    r"(https?://)?([a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9\-]+)*\.[a-z]{2,})",
    re.IGNORECASE,
)

EMAIL_IN_TEXT_REGEX = re.compile(r"[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}", re.IGNORECASE)


def defang_value(kind: IOCType, value: str) -> str:
    """Return a SOC-safe defanged representation of an IOC."""
    if kind == IOCType.URL:
        defanged = re.sub(r"^https://", "hxxps://", value, flags=re.IGNORECASE)
        defanged = re.sub(r"^http://", "hxxp://", defanged, flags=re.IGNORECASE)
        defanged = re.sub(r"^ftp://", "fxp://", defanged, flags=re.IGNORECASE)
        try:
            parsed = urlparse(value)
            hostname = parsed.hostname
        except ValueError:
            hostname = None
        if hostname:
            safe_host = hostname.replace(".", "[.]")
            defanged = re.sub(
                re.escape(hostname),
                lambda _: safe_host,
                defanged,
                count=1,
                flags=re.IGNORECASE,
            )
        return defanged
    if kind in (IOCType.DOMAIN, IOCType.IP):
        return value.replace(".", "[.]")
    if kind == IOCType.EMAIL:
        return value.replace("@", "[@]").replace(".", "[.]")
    return value


def _domains_aligned(dom_a: str | None, dom_b: str | None) -> bool:
    if not dom_a or not dom_b:
        return True
    return registrable_domain(dom_a) == registrable_domain(dom_b)


def _check_authentication(parsed: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    auth = parsed.auth

    if auth.spf == AuthStatus.FAIL:
        findings.append(
            Finding(
                rule_id="AUTH-001",
                title="SPF authentication failed",
                category="Authentication",
                severity=Severity.HIGH,
                score=20,
                explanation=(
                    "The sending server IP is not authorized by the sender domain's SPF record "
                    "(spf=fail), a strong indicator of sender spoofing."
                ),
                evidence=f"spf={auth.spf.value} (smtp.mailfrom={auth.spf_domain or 'unknown'})",
                mitre_attack=[MITRE_CATALOG["T1566"]],
            )
        )
    elif auth.spf == AuthStatus.SOFTFAIL:
        findings.append(
            Finding(
                rule_id="AUTH-001",
                title="SPF authentication soft-failed",
                category="Authentication",
                severity=Severity.MEDIUM,
                score=10,
                explanation=(
                    "The sending host is not explicitly permitted by SPF (spf=softfail). "
                    "This can happen with misconfigured forwarders or spoofed senders."
                ),
                evidence=f"spf={auth.spf.value} (smtp.mailfrom={auth.spf_domain or 'unknown'})",
                mitre_attack=[MITRE_CATALOG["T1566"]],
            )
        )
    elif auth.spf in (AuthStatus.PERMERROR, AuthStatus.TEMPERROR):
        findings.append(
            Finding(
                rule_id="AUTH-001",
                title=f"SPF evaluation error ({auth.spf.value})",
                category="Authentication",
                severity=Severity.LOW,
                score=6,
                explanation="SPF could not be cleanly verified due to a DNS/policy error.",
                evidence=f"spf={auth.spf.value}",
                mitre_attack=[MITRE_CATALOG["T1566"]],
            )
        )

    if auth.dkim == AuthStatus.FAIL:
        findings.append(
            Finding(
                rule_id="AUTH-002",
                title="DKIM cryptographic signature failed",
                category="Authentication",
                severity=Severity.HIGH,
                score=20,
                explanation=(
                    "The message's DKIM signature failed verification (dkim=fail), indicating "
                    "the email was tampered with in transit or forged."
                ),
                evidence=f"dkim={auth.dkim.value} (d={auth.dkim_domain or 'unknown'})",
                mitre_attack=[MITRE_CATALOG["T1566"]],
            )
        )

    if auth.dmarc == AuthStatus.FAIL:
        findings.append(
            Finding(
                rule_id="AUTH-003",
                title="DMARC policy check failed",
                category="Authentication",
                severity=Severity.HIGH,
                score=25,
                explanation=(
                    "The email failed DMARC alignment/authentication (dmarc=fail), meaning "
                    "neither SPF nor DKIM passed in alignment with the visible From domain."
                ),
                evidence=f"dmarc={auth.dmarc.value}",
                mitre_attack=[MITRE_CATALOG["T1566"]],
            )
        )

    if (
        auth.spf == AuthStatus.MISSING
        and auth.dkim == AuthStatus.MISSING
        and auth.dmarc == AuthStatus.MISSING
    ):
        findings.append(
            Finding(
                rule_id="AUTH-004",
                title="Missing email authentication headers",
                category="Authentication",
                severity=Severity.LOW,
                score=8,
                explanation=(
                    "No Authentication-Results or Received-SPF headers were found. "
                    "Sender authenticity cannot be verified from headers alone."
                ),
                evidence="SPF=missing, DKIM=missing, DMARC=missing",
                mitre_attack=[MITRE_CATALOG["T1566"]],
            )
        )

    from_domain = parsed.from_addr.domain if parsed.from_addr else None
    if from_domain and auth.dkim == AuthStatus.PASS and auth.dkim_domain:
        if not _domains_aligned(from_domain, auth.dkim_domain):
            findings.append(
                Finding(
                    rule_id="AUTH-005",
                    title="DKIM signing domain misaligned with From domain",
                    category="Authentication",
                    severity=Severity.MEDIUM,
                    score=12,
                    explanation=(
                        "DKIM passed, but the signing domain (d=) does not match the visible "
                        "From domain, which can indicate third-party abuse or spoofing."
                    ),
                    evidence=f"From={from_domain} vs DKIM d={auth.dkim_domain}",
                    mitre_attack=[MITRE_CATALOG["T1566"]],
                )
            )

    return findings


def _check_headers(parsed: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    if not parsed.from_addr:
        return findings

    from_dom = parsed.from_addr.domain

    if parsed.reply_to and not _domains_aligned(from_dom, parsed.reply_to.domain):
        findings.append(
            Finding(
                rule_id="HDR-001",
                title="From and Reply-To domains do not match",
                category="Headers",
                severity=Severity.MEDIUM,
                score=15,
                explanation=(
                    "Replies are routed to a different domain than the visible From address, "
                    "a common tactic in BEC and credential harvesting to hijack responses."
                ),
                evidence=f"From={parsed.from_addr.address} vs Reply-To={parsed.reply_to.address}",
                mitre_attack=[MITRE_CATALOG["T1566"]],
            )
        )

    if parsed.return_path and not _domains_aligned(from_dom, parsed.return_path.domain):
        findings.append(
            Finding(
                rule_id="HDR-002",
                title="From and Return-Path domains do not match",
                category="Headers",
                severity=Severity.LOW,
                score=10,
                explanation=(
                    "The envelope sender (Return-Path) uses a different domain than the visible "
                    "From header. Legitimate bulk mailers sometimes do this, but combined with "
                    "other signals it points to spoofing."
                ),
                evidence=(
                    f"From={parsed.from_addr.address} vs "
                    f"Return-Path={parsed.return_path.address}"
                ),
                mitre_attack=[MITRE_CATALOG["T1566"]],
            )
        )

    # Display name spoofing: embedded foreign email or brand impersonation
    display = parsed.from_addr.display_name
    if display:
        embedded_emails = EMAIL_IN_TEXT_REGEX.findall(display)
        for emb in embedded_emails:
            if emb.lower() != parsed.from_addr.address:
                findings.append(
                    Finding(
                        rule_id="HDR-003",
                        title="Display name contains a different email address",
                        category="Headers",
                        severity=Severity.HIGH,
                        score=20,
                        explanation=(
                            "The sender's display name embeds a different email address than the "
                            "actual From address to deceive recipients on mobile/webmail clients."
                        ),
                        evidence=f'Display="{display}" vs From={parsed.from_addr.address}',
                        mitre_attack=[MITRE_CATALOG["T1566"]],
                    )
                )
                break

        brand = detect_brand_in_display_name(display)
        if brand and not is_official_domain(from_dom, brand):
            findings.append(
                Finding(
                    rule_id="HDR-003",
                    title=f"Display name impersonates {brand}",
                    category="Headers",
                    severity=Severity.HIGH,
                    score=18,
                    explanation=(
                        f"The sender display name claims to be {brand}, but the actual From "
                        f"domain ({from_dom}) is not an official {brand} domain."
                    ),
                    evidence=f'Display="{display}" vs From={parsed.from_addr.address}',
                    mitre_attack=[MITRE_CATALOG["T1566"]],
                )
            )

    return findings


def _check_links(parsed: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    seen_rules_evidence: set[tuple[str, str]] = set()

    for link in parsed.links:
        if link.source == "form":
            ev = f"<form action='{link.href}'>"
            if ("URL-005", ev) not in seen_rules_evidence:
                seen_rules_evidence.add(("URL-005", ev))
                findings.append(
                    Finding(
                        rule_id="URL-005",
                        title="Embedded HTML form submits to external URL",
                        category="Links",
                        severity=Severity.HIGH,
                        score=20,
                        explanation=(
                            "The email embeds an HTML form that posts user input directly to an "
                            "external endpoint, commonly used for credential harvesting."
                        ),
                        evidence=ev,
                        mitre_attack=[MITRE_CATALOG["T1566.002"]],
                    )
                )

        if link.scheme in ("javascript", "data"):
            ev = f"{link.scheme}: URI in link"
            if ("URL-003", ev) not in seen_rules_evidence:
                seen_rules_evidence.add(("URL-003", ev))
                findings.append(
                    Finding(
                        rule_id="URL-003",
                        title=f"Dangerous {link.scheme}: URI in link",
                        category="Links",
                        severity=Severity.HIGH,
                        score=20,
                        explanation=(
                            f"A link uses a {link.scheme}: URI scheme instead of HTTPS, "
                            "which can be used to execute scripts or smuggle payloads."
                        ),
                        evidence=link.href[:120],
                        mitre_attack=[MITRE_CATALOG["T1566.002"]],
                    )
                )
            continue

        # Anchor text vs actual href mismatch
        if link.anchor_text and link.domain:
            anchor_match = ANCHOR_URL_REGEX.search(link.anchor_text)
            if anchor_match:
                has_scheme = bool(anchor_match.group(1))
                shown_host = anchor_match.group(2).lower()
                tld = shown_host.rsplit(".", 1)[-1]
                if (has_scheme or tld not in FILE_EXT_NOT_TLDS) and not _domains_aligned(
                    shown_host, link.domain
                ):
                    ev = f'Text="{link.anchor_text}" -> href="{link.href}"'
                    if ("URL-001", ev) not in seen_rules_evidence:
                        seen_rules_evidence.add(("URL-001", ev))
                        findings.append(
                            Finding(
                                rule_id="URL-001",
                                title="Link text domain differs from actual target URL",
                                category="Links",
                                severity=Severity.HIGH,
                                score=25,
                                explanation=(
                                    f"The visible link text displays '{shown_host}', but clicking "
                                    f"it navigates to '{link.domain}'. This is a classic deceptive "
                                    "phishing link technique."
                                ),
                                evidence=ev,
                                mitre_attack=[MITRE_CATALOG["T1566.002"]],
                            )
                        )

        # IP-literal URL
        if link.is_ip_literal:
            ev = link.href
            if ("URL-002", ev) not in seen_rules_evidence:
                seen_rules_evidence.add(("URL-002", ev))
                findings.append(
                    Finding(
                        rule_id="URL-002",
                        title="Link points to a raw IP address",
                        category="Links",
                        severity=Severity.HIGH,
                        score=20,
                        explanation=(
                            "The link navigates directly to an IP address rather than a registered "
                            "domain, a pattern often used by ephemeral phishing infrastructure."
                        ),
                        evidence=ev,
                        mitre_attack=[MITRE_CATALOG["T1566.002"]],
                    )
                )

        # Userinfo '@' obfuscation or Punycode IDN link
        parsed_url = urlparse(link.href)
        if "@" in (parsed_url.netloc or ""):
            ev = link.href
            if ("URL-003", ev) not in seen_rules_evidence:
                seen_rules_evidence.add(("URL-003", ev))
                findings.append(
                    Finding(
                        rule_id="URL-003",
                        title="URL uses '@' userinfo obfuscation",
                        category="Links",
                        severity=Severity.HIGH,
                        score=20,
                        explanation=(
                            "The URL contains an '@' symbol in the authority section, which "
                            "causes browsers to ignore the text before '@' and connect to the "
                            "host after it."
                        ),
                        evidence=ev,
                        mitre_attack=[MITRE_CATALOG["T1566.002"]],
                    )
                )

        if link.is_punycode:
            ev = f"{link.domain} (decodes to {link.decoded_domain})"
            if ("URL-003", ev) not in seen_rules_evidence:
                seen_rules_evidence.add(("URL-003", ev))
                findings.append(
                    Finding(
                        rule_id="URL-003",
                        title="Punycode (IDN) domain in link",
                        category="Links",
                        severity=Severity.HIGH,
                        score=20,
                        explanation=(
                            "A link points to an internationalized punycode domain (xn--), "
                            "frequently abused for Unicode homograph spoofing."
                        ),
                        evidence=ev,
                        mitre_attack=[
                            MITRE_CATALOG["T1566.002"],
                            MITRE_CATALOG["T1583.001"],
                        ],
                    )
                )

        # URL shorteners & high-risk TLDs
        reg_dom = registrable_domain(link.domain) if link.domain else ""
        if reg_dom in URL_SHORTENERS:
            ev = link.href
            if ("URL-004", ev) not in seen_rules_evidence:
                seen_rules_evidence.add(("URL-004", ev))
                findings.append(
                    Finding(
                        rule_id="URL-004",
                        title="URL shortener hides final destination",
                        category="Links",
                        severity=Severity.MEDIUM,
                        score=10,
                        explanation=(
                            f"The link uses the URL shortener '{reg_dom}', obscuring the true "
                            "destination domain from recipients and mail gateways."
                        ),
                        evidence=ev,
                        mitre_attack=[MITRE_CATALOG["T1566.002"]],
                    )
                )
        elif link.domain and any(link.domain.endswith(tld) for tld in HIGH_RISK_TLDS):
            matched_tld = next(tld for tld in HIGH_RISK_TLDS if link.domain.endswith(tld))
            ev = f"{link.domain} (TLD {matched_tld})"
            if ("URL-004", ev) not in seen_rules_evidence:
                seen_rules_evidence.add(("URL-004", ev))
                findings.append(
                    Finding(
                        rule_id="URL-004",
                        title=f"Link uses high-risk TLD ({matched_tld})",
                        category="Links",
                        severity=Severity.MEDIUM,
                        score=12,
                        explanation=(
                            f"The destination domain '{link.domain}' uses the '{matched_tld}' TLD, "
                            "which is disproportionately abused in phishing campaigns."
                        ),
                        evidence=ev,
                        mitre_attack=[MITRE_CATALOG["T1566.002"]],
                    )
                )

    return findings


def _check_lookalike_domains(parsed: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []
    candidates: list[tuple[str, str]] = []

    if parsed.from_addr:
        candidates.append((parsed.from_addr.domain, "From header"))
    if parsed.reply_to:
        candidates.append((parsed.reply_to.domain, "Reply-To header"))
    if parsed.return_path:
        candidates.append((parsed.return_path.domain, "Return-Path header"))
    for link in parsed.links:
        if link.domain and not link.is_ip_literal:
            candidates.append((link.domain, "Email link"))

    reported_domains: set[str] = set()
    for domain, context in candidates:
        if domain in reported_domains:
            continue
        match = detect_brand_lookalike(domain)
        if match:
            reported_domains.add(domain)
            decoded_note = (
                f" (decodes to '{match.decoded_domain}')"
                if match.decoded_domain != match.domain
                else ""
            )
            findings.append(
                Finding(
                    rule_id="DOM-001",
                    title=f"Lookalike domain impersonating {match.brand}",
                    category="Domains",
                    severity=Severity.CRITICAL,
                    score=30,
                    explanation=(
                        f"Domain '{match.domain}'{decoded_note} in {context} impersonates "
                        f"{match.brand} (official: {match.official_domain}) via {match.technique}."
                    ),
                    evidence=f"{context}: {match.domain} ~ {match.official_domain}",
                    mitre_attack=[
                        MITRE_CATALOG["T1583.001"],
                        MITRE_CATALOG["T1566.002"],
                    ],
                )
            )

    return findings


def _check_attachments(parsed: ParsedEmail) -> list[Finding]:
    findings: list[Finding] = []

    for att in parsed.attachments:
        if att.is_double_extension:
            findings.append(
                Finding(
                    rule_id="ATT-001",
                    title=f"Double file extension attachment: {att.filename}",
                    category="Attachments",
                    severity=Severity.CRITICAL,
                    score=35,
                    explanation=(
                        f"Attachment '{att.filename}' hides a dangerous final extension behind a "
                        "benign-looking document extension to trick users into executing it."
                    ),
                    evidence=f"{att.filename} (SHA-256: {att.sha256})",
                    mitre_attack=[
                        MITRE_CATALOG["T1566.001"],
                        MITRE_CATALOG["T1036.007"],
                        MITRE_CATALOG["T1204.002"],
                    ],
                )
            )
        elif att.is_executable:
            findings.append(
                Finding(
                    rule_id="ATT-002",
                    title=f"Executable or script attachment: {att.filename}",
                    category="Attachments",
                    severity=Severity.CRITICAL,
                    score=35,
                    explanation=(
                        f"Attachment '{att.filename}' has an executable/script extension "
                        f"({att.extensions[-1] if att.extensions else 'unknown'}) capable of "
                        "direct code execution."
                    ),
                    evidence=f"{att.filename} (SHA-256: {att.sha256})",
                    mitre_attack=[
                        MITRE_CATALOG["T1566.001"],
                        MITRE_CATALOG["T1204.002"],
                    ],
                )
            )
        elif att.is_macro_enabled:
            findings.append(
                Finding(
                    rule_id="ATT-003",
                    title=f"Macro-enabled Office attachment: {att.filename}",
                    category="Attachments",
                    severity=Severity.HIGH,
                    score=30,
                    explanation=(
                        f"Attachment '{att.filename}' is a macro-enabled Office format "
                        "frequently used to deliver malware loaders via VBA macros."
                    ),
                    evidence=f"{att.filename} (SHA-256: {att.sha256})",
                    mitre_attack=[
                        MITRE_CATALOG["T1566.001"],
                        MITRE_CATALOG["T1204.002"],
                    ],
                )
            )
        elif att.is_html_smuggling:
            findings.append(
                Finding(
                    rule_id="ATT-004",
                    title=f"HTML/SVG smuggling attachment: {att.filename}",
                    category="Attachments",
                    severity=Severity.HIGH,
                    score=25,
                    explanation=(
                        f"Attachment '{att.filename}' is an HTML or SVG file, commonly used for "
                        "offline credential forms or HTML smuggling payload delivery."
                    ),
                    evidence=f"{att.filename} (SHA-256: {att.sha256})",
                    mitre_attack=[
                        MITRE_CATALOG["T1566.001"],
                        MITRE_CATALOG["T1027.006"],
                    ],
                )
            )
        elif att.is_archive:
            findings.append(
                Finding(
                    rule_id="ATT-005",
                    title=f"Archive attachment: {att.filename}",
                    category="Attachments",
                    severity=Severity.MEDIUM,
                    score=12,
                    explanation=(
                        f"Attachment '{att.filename}' is a compressed archive, often used to "
                        "evade attachment scanners or wrap malicious executables."
                    ),
                    evidence=f"{att.filename} (SHA-256: {att.sha256})",
                    mitre_attack=[MITRE_CATALOG["T1566.001"]],
                )
            )

        # MIME type vs benign extension mismatch
        final_ext = att.extensions[-1] if att.extensions else ""
        if final_ext == ".pdf" and any(
            token in att.content_type
            for token in ("msdownload", "x-executable", "javascript", "html", "x-dosexec")
        ):
            findings.append(
                Finding(
                    rule_id="ATT-006",
                    title=f"MIME type mismatch on attachment: {att.filename}",
                    category="Attachments",
                    severity=Severity.HIGH,
                    score=25,
                    explanation=(
                        f"Attachment '{att.filename}' claims to be a PDF, but its MIME "
                        f"Content-Type is '{att.content_type}'."
                    ),
                    evidence=f"{att.filename} Content-Type={att.content_type} (SHA-256: {att.sha256})",
                    mitre_attack=[
                        MITRE_CATALOG["T1566.001"],
                        MITRE_CATALOG["T1036"],
                    ],
                )
            )

    return findings


def _extract_iocs(parsed: ParsedEmail) -> list[IOC]:
    iocs: list[IOC] = []
    seen: set[tuple[IOCType, str]] = set()

    def add(kind: IOCType, value: str, context: str) -> None:
        cleaned = value.strip()
        if not cleaned or (kind, cleaned) in seen:
            return
        seen.add((kind, cleaned))
        iocs.append(
            IOC(
                kind=kind,
                value=cleaned,
                context=context,
                defanged=defang_value(kind, cleaned),
            )
        )

    for ip in parsed.sender_ips:
        add(IOCType.IP, ip, "Received header IP")

    if parsed.from_addr:
        add(IOCType.EMAIL, parsed.from_addr.address, "From header")
        add(IOCType.DOMAIN, parsed.from_addr.domain, "From domain")
    if parsed.reply_to:
        add(IOCType.EMAIL, parsed.reply_to.address, "Reply-To header")
        add(IOCType.DOMAIN, parsed.reply_to.domain, "Reply-To domain")
    if parsed.return_path:
        add(IOCType.EMAIL, parsed.return_path.address, "Return-Path header")
        add(IOCType.DOMAIN, parsed.return_path.domain, "Return-Path domain")

    for link in parsed.links:
        if link.scheme in ("http", "https", "ftp"):
            add(IOCType.URL, link.href, f"Link ({link.source})")
        if link.domain:
            if link.is_ip_literal:
                add(IOCType.IP, link.domain.strip("[]"), "Link IP literal")
            else:
                add(IOCType.DOMAIN, link.domain, f"Link domain ({link.source})")

    for att in parsed.attachments:
        add(IOCType.SHA256, att.sha256, f"Attachment: {att.filename}")

    return iocs


def score_to_verdict(score: int) -> Verdict:
    if score >= 75:
        return Verdict.HIGH_CONFIDENCE_PHISHING
    if score >= 50:
        return Verdict.LIKELY_PHISHING
    if score >= 20:
        return Verdict.SUSPICIOUS
    return Verdict.CLEAN


def analyze_parsed_email(parsed: ParsedEmail, source_file: str = "<memory>") -> AnalysisReport:
    """Run all offline phishing detection rules on a ParsedEmail."""
    findings: list[Finding] = []
    findings.extend(_check_authentication(parsed))
    findings.extend(_check_headers(parsed))
    findings.extend(_check_links(parsed))
    findings.extend(_check_lookalike_domains(parsed))
    findings.extend(_check_attachments(parsed))

    # Sort findings by score descending, then rule_id
    findings.sort(key=lambda f: (-f.score, f.rule_id))

    risk_score = min(100, sum(f.score for f in findings))
    verdict = score_to_verdict(risk_score)

    # Deduplicate MITRE ATT&CK techniques while preserving deterministic order
    mitre_map: dict[str, MitreTechnique] = {}
    for finding in findings:
        for tech in finding.mitre_attack:
            mitre_map[tech.id] = tech
    mitre_techniques = [mitre_map[k] for k in sorted(mitre_map)]

    iocs = _extract_iocs(parsed)

    if not findings:
        summary = "No phishing indicators detected; email headers, links, and attachments look clean."
    else:
        top_titles = "; ".join(f.title for f in findings[:3])
        summary = (
            f"Detected {len(findings)} indicator(s) totaling risk score {risk_score}/100 "
            f"({verdict.value}): {top_titles}."
        )

    return AnalysisReport(
        schema_version=SCHEMA_VERSION,
        analyzed_at=datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
        source_file=source_file,
        email=parsed,
        risk_score=risk_score,
        verdict=verdict,
        findings=findings,
        mitre_techniques=mitre_techniques,
        iocs=iocs,
        summary=summary,
    )


def analyze_eml_file(path: Path) -> AnalysisReport:
    """Parse and analyze an .eml file completely offline."""
    parsed = parse_eml_file(path)
    return analyze_parsed_email(parsed, source_file=path.name)
