"""Approval-gated, read-only VirusTotal and AbuseIPDB lookups plus MITRE STIX."""
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

from soc_agent.guardrails.approval import ApprovalStore
from .http import request_json, safe_endpoint

HASH_RE = re.compile(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")


def validate_ioc(value: str, kind: str) -> str:
    candidate = value.strip()
    if kind == "ip":
        address = ipaddress.ip_address(candidate)
        if not address.is_global:
            raise ValueError("external enrichment is blocked for private, reserved, and non-global IP addresses")
        return str(address)
    if kind == "hash":
        if not HASH_RE.fullmatch(candidate):
            raise ValueError("file hash must be MD5, SHA-1, or SHA-256 hex")
        return candidate.lower()
    if kind == "domain":
        if len(candidate) > 253 or candidate.endswith((".local", ".localhost", ".invalid", ".test", ".example")):
            raise ValueError("internal, reserved, or documentation domains cannot be sent for enrichment")
        try:
            ascii_name = candidate.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("domain name is invalid") from exc
        labels = ascii_name.split(".")
        if len(labels) < 2 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
            raise ValueError("domain name is invalid")
        return ascii_name
    raise ValueError("IOC kind must be ip, domain, or hash")


def _require_approval(approvals: ApprovalStore, approval_id: str, indicator: str) -> None:
    if not approvals.consume(approval_id, "external_indicator_lookup", indicator):
        raise PermissionError("a current, unused approval for this exact indicator is required")


class VirusTotalClient:
    def __init__(self, api_key: str, *, base_url: str = "https://www.virustotal.com/api/v3", timeout: int = 15):
        if not api_key:
            raise ValueError("VIRUSTOTAL_API_KEY is required")
        self.base = safe_endpoint(base_url)
        self.api_key, self.timeout = api_key, timeout

    def lookup(self, value: str, kind: str, *, approval_id: str, approvals: ApprovalStore) -> dict[str, Any]:
        ioc = validate_ioc(value, kind)
        _require_approval(approvals, approval_id, ioc)
        endpoint = {"ip": "ip_addresses", "domain": "domains", "hash": "files"}[kind]
        result = request_json(f"{self.base}/{endpoint}/{quote(ioc, safe='')}", headers={"x-apikey": self.api_key}, timeout=self.timeout)
        attributes = result.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
        return {"source": "VirusTotal", "ioc": ioc, "kind": kind, "reputation": attributes.get("reputation"), "analysis_stats": stats, "last_analysis_date": attributes.get("last_analysis_date"), "lookup_id": result.get("data", {}).get("id")}


class AbuseIPDBClient:
    def __init__(self, api_key: str, *, base_url: str = "https://api.abuseipdb.com/api/v2", timeout: int = 15):
        if not api_key:
            raise ValueError("ABUSEIPDB_API_KEY is required")
        self.base = safe_endpoint(base_url)
        self.api_key, self.timeout = api_key, timeout

    def lookup_ip(self, value: str, *, approval_id: str, approvals: ApprovalStore, max_age_days: int = 90) -> dict[str, Any]:
        ioc = validate_ioc(value, "ip")
        if not 1 <= max_age_days <= 365:
            raise ValueError("max_age_days must be 1-365")
        _require_approval(approvals, approval_id, ioc)
        query = urlencode({"ipAddress": ioc, "maxAgeInDays": max_age_days})
        result = request_json(f"{self.base}/check?{query}", headers={"Key": self.api_key}, timeout=self.timeout)
        data = result.get("data", {})
        return {"source": "AbuseIPDB", "ioc": ioc, "abuse_confidence_score": data.get("abuseConfidenceScore"), "total_reports": data.get("totalReports"), "last_reported_at": data.get("lastReportedAt"), "usage_type": data.get("usageType"), "country_code": data.get("countryCode")}


class MitreCatalog:
    """Read a user-supplied official ATT&CK STIX bundle; no network update is implicit."""

    def __init__(self, bundle_path: str | Path, *, max_bytes: int = 100 * 1024 * 1024):
        path = Path(bundle_path)
        if not path.is_file() or path.stat().st_size > max_bytes:
            raise ValueError("ATT&CK bundle is missing or exceeds 100 MiB")
        bundle = json.loads(path.read_text(encoding="utf-8"))
        objects = bundle.get("objects", [])
        if not isinstance(objects, list):
            raise ValueError("STIX bundle must contain an objects array")
        self.techniques: dict[str, dict[str, Any]] = {}
        for item in objects:
            if not isinstance(item, dict) or item.get("type") != "attack-pattern" or item.get("revoked") or item.get("x_mitre_deprecated"):
                continue
            external_id = next((ref.get("external_id") for ref in item.get("external_references", []) if ref.get("source_name") == "mitre-attack" and isinstance(ref.get("external_id"), str)), None)
            if external_id and re.fullmatch(r"T\d{4}(?:\.\d{3})?", external_id):
                self.techniques[external_id] = {"id": external_id, "name": str(item.get("name", ""))[:300], "description": str(item.get("description", ""))[:2000], "platforms": item.get("x_mitre_platforms", []), "tactics": [phase.get("phase_name") for phase in item.get("kill_chain_phases", []) if phase.get("kill_chain_name") == "mitre-attack"]}

    def lookup(self, technique_id: str) -> dict[str, Any] | None:
        if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", technique_id):
            raise ValueError("MITRE technique ID is invalid")
        return self.techniques.get(technique_id)
