"""STIX 2.1 bundle exporter compatible with ThreatPulse-IOC."""

from __future__ import annotations

import ipaddress
import json
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from phishlens.models import IOC, AnalysisReport, IOCType


def _stix_timestamp(dt: datetime | None = None) -> str:
    value = dt or datetime.now(UTC)
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _escape_stix_literal(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _ioc_to_stix_pattern(ioc: IOC) -> str:
    literal = _escape_stix_literal(ioc.value)
    if ioc.kind == IOCType.IP:
        try:
            ip_obj = ipaddress.ip_address(ioc.value)
            obj_type = f"ipv{ip_obj.version}-addr"
        except ValueError:
            obj_type = "ipv4-addr"
        return f"[{obj_type}:value = '{literal}']"
    if ioc.kind == IOCType.DOMAIN:
        return f"[domain-name:value = '{literal}']"
    if ioc.kind == IOCType.URL:
        return f"[url:value = '{literal}']"
    if ioc.kind == IOCType.EMAIL:
        return f"[email-addr:value = '{literal}']"
    if ioc.kind == IOCType.SHA256:
        return f"[file:hashes.'SHA-256' = '{literal}']"
    return f"[artifact:payload_bin = '{literal}']"


def build_stix_bundle(report: AnalysisReport) -> dict[str, Any]:
    """Build a STIX 2.1 bundle dict from an AnalysisReport."""
    created_at = _stix_timestamp()
    external_refs = [
        {
            "source_name": "mitre-attack",
            "external_id": tech.id,
            "url": tech.url,
            "description": f"{tech.name} ({tech.tactic})",
        }
        for tech in report.mitre_techniques
    ]

    objects: list[dict[str, Any]] = []
    for ioc in report.iocs:
        indicator: dict[str, Any] = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid4()}",
            "created": created_at,
            "modified": created_at,
            "valid_from": created_at,
            "name": ioc.value,
            "description": f"Extracted by PhishLens from {report.source_file} ({ioc.context})",
            "pattern_type": "stix",
            "pattern_version": "2.1",
            "pattern": _ioc_to_stix_pattern(ioc),
            "indicator_types": (
                ["malicious-activity"]
                if report.risk_score >= 50
                else ["anomalous-activity"]
                if report.risk_score >= 20
                else ["benign"]
            ),
            "labels": ["phishlens", report.verdict.value.lower(), ioc.kind.value],
            "confidence": report.risk_score,
        }
        if external_refs:
            indicator["external_references"] = external_refs
        objects.append(indicator)

    return {
        "type": "bundle",
        "id": f"bundle--{uuid4()}",
        "objects": objects,
    }


def render_stix_json(report: AnalysisReport) -> str:
    """Serialize an AnalysisReport's IOCs as a formatted STIX 2.1 JSON bundle."""
    return json.dumps(build_stix_bundle(report), indent=2, ensure_ascii=False) + "\n"
