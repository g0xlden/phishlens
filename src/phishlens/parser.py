"""Offline RFC 5322 / MIME .eml email parser using Python standard library only."""

from __future__ import annotations

import email
import email.policy
import hashlib
import ipaddress
import re
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlparse

from phishlens.brands import decode_idna_domain
from phishlens.models import (
    AttachmentInfo,
    AuthResults,
    AuthStatus,
    EmailAddress,
    ExtractedLink,
    ParsedEmail,
)

URL_REGEX = re.compile(
    r"(?:https?://|ftp://)(?:\[[0-9a-fA-F:]+\]|[^\s<>\"'{}\[\]()]+)[^\s<>\"'{}\[\]]*",
    re.IGNORECASE,
)

IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".xlam", ".xlsb"}
EXECUTABLE_EXTENSIONS = {
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".hta",
    ".msi",
    ".dll",
    ".com",
    ".pif",
    ".jar",
    ".lnk",
    ".iso",
    ".img",
}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".cab", ".gz", ".tar"}
HTML_SMUGGLING_EXTENSIONS = {".html", ".htm", ".svg", ".shtml"}
BAIT_DOC_EXTENSIONS = {
    ".pdf",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".txt",
    ".rtf",
    ".jpg",
    ".jpeg",
    ".png",
}


class _LinkHTMLParser(HTMLParser):
    """Extract anchor links and form action URLs from HTML email bodies."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str, str]] = []  # (href, anchor_text, source)
        self._in_anchor = False
        self._current_href = ""
        self._current_text_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        tag_lower = tag.lower()
        if tag_lower == "a" and "href" in attr_map:
            self._in_anchor = True
            self._current_href = attr_map["href"].strip()
            self._current_text_parts = []
        elif tag_lower == "form" and attr_map.get("action"):
            self.links.append((attr_map["action"].strip(), "<form action>", "form"))
        elif tag_lower == "area" and attr_map.get("href"):
            self.links.append((attr_map["href"].strip(), attr_map.get("alt", ""), "html"))

    def handle_data(self, data: str) -> None:
        if self._in_anchor:
            self._current_text_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._in_anchor:
            anchor_text = " ".join("".join(self._current_text_parts).split())
            if self._current_href:
                self.links.append((self._current_href, anchor_text, "html"))
            self._in_anchor = False
            self._current_href = ""
            self._current_text_parts = []


def _parse_single_address(raw: str | None) -> EmailAddress | None:
    if not raw:
        return None
    display_name, addr = parseaddr(raw)
    addr = addr.strip().lower()
    if not addr or "@" not in addr:
        return None
    domain = addr.rsplit("@", 1)[1].strip().strip(">").lower()
    return EmailAddress(display_name=display_name.strip(), address=addr, domain=domain)


def _parse_address_list(values: list[str]) -> list[EmailAddress]:
    results: list[EmailAddress] = []
    for display_name, addr in getaddresses(values):
        addr = addr.strip().lower()
        if addr and "@" in addr:
            domain = addr.rsplit("@", 1)[1].strip().lower()
            results.append(
                EmailAddress(display_name=display_name.strip(), address=addr, domain=domain)
            )
    return results


def _parse_auth_status(raw_value: str | None) -> AuthStatus:
    if not raw_value:
        return AuthStatus.MISSING
    norm = raw_value.strip().lower()
    mapping = {
        "pass": AuthStatus.PASS,
        "fail": AuthStatus.FAIL,
        "hardfail": AuthStatus.FAIL,
        "softfail": AuthStatus.SOFTFAIL,
        "neutral": AuthStatus.NEUTRAL,
        "none": AuthStatus.NONE,
        "temperror": AuthStatus.TEMPERROR,
        "permerror": AuthStatus.PERMERROR,
    }
    return mapping.get(norm, AuthStatus.MISSING)


def _parse_auth_headers(msg: EmailMessage) -> AuthResults:
    raw_headers: list[str] = []
    for hdr_name in ("Authentication-Results", "ARC-Authentication-Results", "Received-SPF"):
        raw_headers.extend(str(v) for v in msg.get_all(hdr_name, []))

    spf = AuthStatus.MISSING
    dkim = AuthStatus.MISSING
    dmarc = AuthStatus.MISSING
    spf_domain: str | None = None
    dkim_domain: str | None = None

    primary_auth_headers = [str(v) for v in msg.get_all("Authentication-Results", [])]
    arc_auth_headers = [str(v) for v in msg.get_all("ARC-Authentication-Results", [])]

    def _consume_auth_headers(headers_list: list[str], *, allow_dkim_override: bool) -> None:
        nonlocal spf, dkim, dmarc, spf_domain, dkim_domain
        for header in headers_list:
            for clause in header.split(";"):
                clause_str = clause.strip()
                if not clause_str:
                    continue

                if spf == AuthStatus.MISSING:
                    m = re.search(
                        r"\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)\b",
                        clause_str,
                        re.I,
                    )
                    if m:
                        spf = _parse_auth_status(m.group(1))
                        m_spf_dom = re.search(r"smtp\.mailfrom=([^\s;]+)", clause_str, re.I)
                        if m_spf_dom:
                            val = m_spf_dom.group(1).strip().strip("<>").lower()
                            spf_domain = val.rsplit("@", 1)[-1] if "@" in val else val

                m_dkim = re.search(
                    r"\bdkim=(pass|fail|neutral|none|temperror|permerror)\b",
                    clause_str,
                    re.I,
                )
                if m_dkim:
                    status_candidate = _parse_auth_status(m_dkim.group(1))
                    if dkim == AuthStatus.MISSING or (
                        allow_dkim_override
                        and status_candidate == AuthStatus.PASS
                        and dkim != AuthStatus.PASS
                    ):
                        dkim = status_candidate
                        m_dkim_dom = re.search(r"header\.d=([^\s;]+)", clause_str, re.I)
                        dkim_domain = m_dkim_dom.group(1).strip().lower() if m_dkim_dom else None

                if dmarc == AuthStatus.MISSING:
                    m = re.search(
                        r"\bdmarc=(pass|fail|none|temperror|permerror)\b",
                        clause_str,
                        re.I,
                    )
                    if m:
                        dmarc = _parse_auth_status(m.group(1))

    # Receiving MTA Authentication-Results take precedence; ARC only fills missing fields
    _consume_auth_headers(primary_auth_headers, allow_dkim_override=True)
    _consume_auth_headers(arc_auth_headers, allow_dkim_override=False)

    # Fallback to Received-SPF header if Authentication-Results had no SPF result
    if spf == AuthStatus.MISSING:
        for header in msg.get_all("Received-SPF", []):
            m = re.match(r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", str(header), re.I)
            if m:
                spf = _parse_auth_status(m.group(1))
                break

    # Fallback to DKIM-Signature d= tag for DKIM domain
    if dkim_domain is None:
        for header in msg.get_all("DKIM-Signature", []):
            m = re.search(r"\bd=([^\s;]+)", str(header), re.I)
            if m:
                dkim_domain = m.group(1).strip().lower()
                break

    return AuthResults(
        spf=spf,
        dkim=dkim,
        dmarc=dmarc,
        spf_domain=spf_domain,
        dkim_domain=dkim_domain,
        raw_headers=raw_headers,
    )


def _is_ip_literal(host: str) -> bool:
    if not host:
        return False
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def _trim_text_url(raw: str) -> str:
    """Trim trailing prose punctuation from plain-text URLs while preserving balanced parens."""
    url = raw.strip()
    while url and url[-1] in ".,;:!?":
        url = url[:-1]
    while url.endswith(")") and url.count(")") > url.count("("):
        url = url[:-1]
    while url.endswith("]") and url.count("]") > url.count("["):
        url = url[:-1]
    return url


def _build_link(href: str, anchor_text: str, source: str) -> ExtractedLink | None:
    cleaned = _trim_text_url(href) if source == "text" else href.strip()
    if not cleaned or cleaned.startswith(("#", "mailto:", "tel:")):
        return None

    try:
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower()
    except ValueError:
        return None

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https", "ftp", "javascript", "data"):
        return None

    decoded_domain, is_punycode = decode_idna_domain(host) if host else ("", False)
    return ExtractedLink(
        href=cleaned,
        anchor_text=anchor_text.strip(),
        domain=host,
        scheme=scheme,
        source=source,
        is_ip_literal=_is_ip_literal(host),
        is_punycode=is_punycode,
        decoded_domain=decoded_domain,
    )


def _extract_sender_ips(msg: EmailMessage) -> list[str]:
    ips: list[str] = []
    seen: set[str] = set()
    for header in msg.get_all("Received", []):
        for match in IPV4_REGEX.findall(str(header)):
            try:
                ip_obj = ipaddress.ip_address(match)
            except ValueError:
                continue
            # Skip loopback and RFC 1918 private hops, keep public + RFC 5737 documentation IPs
            if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_unspecified:
                # RFC 5737 TEST-NET ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
                # are marked is_private=True in Python's ipaddress module; keep them for synthetic demos.
                test_nets = (
                    ipaddress.ip_network("192.0.2.0/24"),
                    ipaddress.ip_network("198.51.100.0/24"),
                    ipaddress.ip_network("203.0.113.0/24"),
                )
                if not any(ip_obj in net for net in test_nets):
                    continue
            if match not in seen:
                seen.add(match)
                ips.append(match)
    return ips


def _analyze_attachment(filename: str, content_type: str, payload: bytes) -> AttachmentInfo:
    sha256 = hashlib.sha256(payload).hexdigest()
    suffixes = [s.lower() for s in Path(filename).suffixes]
    final_ext = suffixes[-1] if suffixes else ""

    is_macro = final_ext in MACRO_EXTENSIONS
    is_exec = final_ext in EXECUTABLE_EXTENSIONS
    is_archive = final_ext in ARCHIVE_EXTENSIONS
    is_html = final_ext in HTML_SMUGGLING_EXTENSIONS
    is_double = (
        len(suffixes) >= 2
        and suffixes[-2] in BAIT_DOC_EXTENSIONS
        and final_ext in (EXECUTABLE_EXTENSIONS | MACRO_EXTENSIONS | HTML_SMUGGLING_EXTENSIONS)
    )

    return AttachmentInfo(
        filename=filename,
        content_type=content_type.lower(),
        size_bytes=len(payload),
        sha256=sha256,
        extensions=suffixes,
        is_double_extension=is_double,
        is_macro_enabled=is_macro,
        is_executable=is_exec,
        is_archive=is_archive,
        is_html_smuggling=is_html,
    )


def parse_eml_bytes(raw_bytes: bytes) -> ParsedEmail:
    """Parse raw .eml bytes completely offline using Python stdlib."""
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    assert isinstance(msg, EmailMessage)

    raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    from_addr = _parse_single_address(msg.get("From"))
    to_addrs = _parse_address_list([str(v) for v in msg.get_all("To", [])])
    reply_to = _parse_single_address(msg.get("Reply-To"))
    return_path = _parse_single_address(msg.get("Return-Path"))
    auth = _parse_auth_headers(msg)
    sender_ips = _extract_sender_ips(msg)

    links: list[ExtractedLink] = []
    seen_link_keys: set[tuple[str, str, str]] = set()
    attachments: list[AttachmentInfo] = []

    def _walk_parts(node: EmailMessage) -> None:
        content_type = node.get_content_type()
        disposition = (node.get_content_disposition() or "").lower()
        filename = node.get_filename()

        # Treat attached/forwarded RFC 822 emails as opaque attachments so their hash is recorded
        # and their inner links are not attributed to the outer message.
        if node is not msg and (
            content_type == "message/rfc822"
            or (node.is_multipart() and disposition == "attachment")
        ):
            inner = node.get_payload()
            if content_type == "message/rfc822" and isinstance(inner, list) and inner:
                payload = inner[0].as_bytes()
            else:
                payload = node.as_bytes()
            default_name = "forwarded.eml" if content_type == "message/rfc822" else "unnamed_attachment"
            attachments.append(
                _analyze_attachment(
                    filename=filename or default_name,
                    content_type=content_type,
                    payload=payload,
                )
            )
            return

        if node.is_multipart():
            for child in node.iter_parts():
                if isinstance(child, EmailMessage):
                    _walk_parts(child)
            return

        # Any explicit attachment or named part (including named text/plain scripts) is an attachment
        if disposition == "attachment" or filename:
            payload = node.get_payload(decode=True) or b""
            attachments.append(
                _analyze_attachment(
                    filename=filename or "unnamed_attachment",
                    content_type=content_type,
                    payload=payload,
                )
            )
            return

        try:
            text_content = node.get_content()
        except Exception:
            raw_part = node.get_payload(decode=True) or b""
            text_content = raw_part.decode("utf-8", errors="replace")

        if not isinstance(text_content, str):
            return

        if content_type == "text/html":
            html_parser = _LinkHTMLParser()
            html_parser.feed(text_content)
            for href, anchor_text, src in html_parser.links:
                link = _build_link(href, anchor_text, src)
                if link:
                    key = (link.href, link.anchor_text, link.source)
                    if key not in seen_link_keys:
                        seen_link_keys.add(key)
                        links.append(link)
        elif content_type == "text/plain":
            for match in URL_REGEX.findall(text_content):
                link = _build_link(match, "", "text")
                if link:
                    key = (link.href, "", "text")
                    if key not in seen_link_keys:
                        seen_link_keys.add(key)
                        links.append(link)

    _walk_parts(msg)

    headers_dict: dict[str, list[str]] = {}
    for key in ("From", "To", "Reply-To", "Return-Path", "Subject", "Date", "Message-ID"):
        vals = [str(v) for v in msg.get_all(key, [])]
        if vals:
            headers_dict[key] = vals

    return ParsedEmail(
        subject=str(msg.get("Subject", "(no subject)")),
        date=str(msg.get("Date", "")),
        message_id=str(msg.get("Message-ID", "")),
        from_addr=from_addr,
        to_addrs=to_addrs,
        reply_to=reply_to,
        return_path=return_path,
        auth=auth,
        links=links,
        attachments=attachments,
        sender_ips=sender_ips,
        raw_size_bytes=len(raw_bytes),
        raw_sha256=raw_sha256,
        headers=headers_dict,
    )


def parse_eml_file(path: Path) -> ParsedEmail:
    """Read and parse an .eml file from disk offline."""
    return parse_eml_bytes(path.read_bytes())
