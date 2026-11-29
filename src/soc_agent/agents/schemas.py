"""Strict structured-analysis validation with Evidence-ID binding."""
from __future__ import annotations

import re
from typing import Any

from soc_agent.guardrails.redact import redact_value

VERDICTS = {"observation", "lead", "high_confidence_lead", "confirmed", "validated", "reportable"}
SEVERITIES = {"informational", "low", "medium", "high", "critical"}
TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
TOP_KEYS = {"summary", "incident_type", "verdict", "severity", "confidence", "findings", "recommendations", "telemetry_gaps"}
FINDING_KEYS = {"title", "description", "severity", "evidence_ids", "mitre_techniques"}


class AnalysisError(ValueError):
    pass


def validate_analysis(value: Any, valid_evidence_ids: set[str], *, known_mitre_ids: set[str] | None = None, expected_incident_type: str | None = None, max_findings: int = 100) -> dict[str, Any]:
    value = redact_value(value)
    if not isinstance(value, dict) or set(value) != TOP_KEYS:
        raise AnalysisError("analysis must contain exactly the documented top-level JSON fields")
    if not isinstance(value["summary"], str) or not value["summary"].strip() or len(value["summary"]) > 5_000:
        raise AnalysisError("summary must be a non-empty string of at most 5000 characters")
    if not isinstance(value["incident_type"], str) or not re.fullmatch(r"[a-z][a-z0-9-]{1,63}", value["incident_type"]):
        raise AnalysisError("incident_type is invalid")
    if expected_incident_type and value["incident_type"] != expected_incident_type:
        raise AnalysisError("model output cannot override the deterministic incident route")
    if not isinstance(value["verdict"], str) or value["verdict"] not in VERDICTS:
        raise AnalysisError("verdict is invalid")
    if not isinstance(value["severity"], str) or value["severity"] not in SEVERITIES:
        raise AnalysisError("severity is invalid")
    confidence = value["confidence"]
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= confidence <= 1:
        raise AnalysisError("confidence must be a number between 0 and 1")
    findings = value["findings"]
    if not isinstance(findings, list) or len(findings) > max_findings:
        raise AnalysisError("findings must be a bounded array")
    clean_findings = []
    for index, finding in enumerate(findings, start=1):
        if not isinstance(finding, dict) or set(finding) != FINDING_KEYS:
            raise AnalysisError(f"finding {index} must contain exactly the documented fields")
        if not isinstance(finding["title"], str) or not finding["title"].strip() or len(finding["title"]) > 300:
            raise AnalysisError(f"finding {index} title is invalid")
        if not isinstance(finding["description"], str) or not finding["description"].strip() or len(finding["description"]) > 5_000:
            raise AnalysisError(f"finding {index} description is invalid")
        if not isinstance(finding["severity"], str) or finding["severity"] not in SEVERITIES:
            raise AnalysisError(f"finding {index} severity is invalid")
        ids = finding["evidence_ids"]
        if not isinstance(ids, list) or not ids or len(ids) > 50 or not all(isinstance(item, str) and item in valid_evidence_ids for item in ids):
            raise AnalysisError(f"finding {index} must reference existing Evidence IDs")
        if len(set(ids)) != len(ids):
            raise AnalysisError(f"finding {index} contains duplicate Evidence IDs")
        techniques = finding["mitre_techniques"]
        if not isinstance(techniques, list) or len(techniques) > 20 or not all(isinstance(item, str) and TECHNIQUE_RE.fullmatch(item) for item in techniques):
            raise AnalysisError(f"finding {index} has invalid MITRE technique IDs")
        if known_mitre_ids is not None and any(item not in known_mitre_ids for item in techniques):
            raise AnalysisError(f"finding {index} references a technique absent from the loaded ATT&CK catalog")
        clean_findings.append({**finding, "evidence_ids": list(ids), "mitre_techniques": list(techniques)})
    for list_name in ("recommendations", "telemetry_gaps"):
        items = value[list_name]
        if not isinstance(items, list) or len(items) > 50 or not all(isinstance(item, str) and len(item) <= 1000 for item in items):
            raise AnalysisError(f"{list_name} must be a bounded list of strings")
    if value["verdict"] in {"confirmed", "validated", "reportable"} and not clean_findings:
        raise AnalysisError("confirmed verdicts require at least one evidence-backed finding")
    return {**value, "confidence": float(confidence), "findings": clean_findings}
