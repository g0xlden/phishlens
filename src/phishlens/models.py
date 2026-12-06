"""Data models for PhishLens analysis results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Verdict(StrEnum):
    CLEAN = "CLEAN"
    SUSPICIOUS = "SUSPICIOUS"
    LIKELY_PHISHING = "LIKELY_PHISHING"
    HIGH_CONFIDENCE_PHISHING = "HIGH_CONFIDENCE_PHISHING"


class AuthStatus(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    SOFTFAIL = "softfail"
    NEUTRAL = "neutral"
    NONE = "none"
    TEMPERROR = "temperror"
    PERMERROR = "permerror"
    MISSING = "missing"


class IOCType(StrEnum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    SHA256 = "sha256"


@dataclass(frozen=True)
class MitreTechnique:
    id: str
    name: str
    tactic: str
    url: str


@dataclass(frozen=True)
class EmailAddress:
    display_name: str
    address: str
    domain: str


@dataclass(frozen=True)
class AuthResults:
    spf: AuthStatus = AuthStatus.MISSING
    dkim: AuthStatus = AuthStatus.MISSING
    dmarc: AuthStatus = AuthStatus.MISSING
    spf_domain: str | None = None
    dkim_domain: str | None = None
    raw_headers: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ExtractedLink:
    href: str
    anchor_text: str
    domain: str
    scheme: str
    source: str
    is_ip_literal: bool = False
    is_punycode: bool = False
    decoded_domain: str = ""


@dataclass(frozen=True)
class AttachmentInfo:
    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    extensions: list[str] = field(default_factory=list)
    is_double_extension: bool = False
    is_macro_enabled: bool = False
    is_executable: bool = False
    is_archive: bool = False
    is_html_smuggling: bool = False


@dataclass(frozen=True)
class ParsedEmail:
    subject: str
    date: str
    message_id: str
    from_addr: EmailAddress | None
    to_addrs: list[EmailAddress]
    reply_to: EmailAddress | None
    return_path: EmailAddress | None
    auth: AuthResults
    links: list[ExtractedLink]
    attachments: list[AttachmentInfo]
    sender_ips: list[str]
    raw_size_bytes: int
    raw_sha256: str
    headers: dict[str, list[str]] = field(default_factory=dict)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    category: str
    severity: Severity
    score: int
    explanation: str
    evidence: str
    mitre_attack: list[MitreTechnique] = field(default_factory=list)


@dataclass(frozen=True)
class IOC:
    kind: IOCType
    value: str
    context: str
    defanged: str


@dataclass(frozen=True)
class AnalysisReport:
    schema_version: str
    analyzed_at: str
    source_file: str
    email: ParsedEmail
    risk_score: int
    verdict: Verdict
    findings: list[Finding]
    mitre_techniques: list[MitreTechnique]
    iocs: list[IOC]
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
