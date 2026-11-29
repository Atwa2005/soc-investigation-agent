"""Safe Markdown and HTML reports rendered only from validated structured JSON."""
from __future__ import annotations

import html
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from string import Template
from typing import Any

from soc_agent.agents.schemas import validate_analysis
from soc_agent.case.manager import CaseManager
from soc_agent.evidence.store import EvidenceStore

TEMPLATE_DIR = Path(__file__).parent / "templates"
MD_ESCAPE = re.compile(r"([\\`*_{}\[\]()#+.!|<>])")


def _md(value: Any) -> str:
    text = str(value).replace("\r", " ").replace("\n", " ")
    return MD_ESCAPE.sub(r"\\\1", text)


def _checked(analysis: dict[str, Any], valid_evidence_ids: set[str], known_mitre_ids: set[str] | None) -> dict[str, Any]:
    core = {key: analysis[key] for key in ("summary", "incident_type", "verdict", "severity", "confidence", "findings", "recommendations", "telemetry_gaps") if key in analysis}
    return validate_analysis(core, valid_evidence_ids, known_mitre_ids=known_mitre_ids if known_mitre_ids is not None else set())


def render_markdown(case_id: str, title: str, analysis: dict[str, Any], valid_evidence_ids: set[str], *, known_mitre_ids: set[str] | None = None) -> str:
    data = _checked(analysis, valid_evidence_ids, known_mitre_ids)
    findings = []
    for item in data["findings"]:
        ids = ", ".join(f"`{_md(evidence_id)}`" for evidence_id in item["evidence_ids"])
        techniques = f"; ATT&CK: {', '.join(_md(t) for t in item['mitre_techniques'])}" if item["mitre_techniques"] else ""
        findings.append(f"- **{_md(item['severity'])} — {_md(item['title'])}:** {_md(item['description'])} Evidence: {ids}{techniques}.")
    to_lines = lambda items: "\n".join(f"- {_md(item)}" for item in items) if items else "- None recorded."
    values = {
        "title": _md(title), "case_id": _md(case_id), "incident_type": _md(data["incident_type"]),
        "verdict": _md(data["verdict"]), "severity": _md(data["severity"]), "confidence": f"{data['confidence']:.2f}",
        "analyzed_at": _md(analysis.get("analyzed_at", "unknown")), "summary": _md(data["summary"]),
        "findings": "\n".join(findings) if findings else "- No evidence-backed findings were generated.",
        "recommendations": to_lines(data["recommendations"]), "telemetry_gaps": to_lines(data["telemetry_gaps"]),
    }
    template = Template((TEMPLATE_DIR / "report.md.tmpl").read_text(encoding="utf-8"))
    return template.substitute(values)


def render_html(case_id: str, title: str, analysis: dict[str, Any], valid_evidence_ids: set[str], *, known_mitre_ids: set[str] | None = None) -> str:
    data = _checked(analysis, valid_evidence_ids, known_mitre_ids)
    esc = lambda value: html.escape(str(value), quote=True)
    findings = []
    for item in data["findings"]:
        ids = ", ".join(item["evidence_ids"])
        tech = f"; ATT&CK: {', '.join(item['mitre_techniques'])}" if item["mitre_techniques"] else ""
        findings.append(f"<li><strong>{esc(item['severity'])} — {esc(item['title'])}:</strong> {esc(item['description'])} <span class=\"evidence\">Evidence: {esc(ids)}{esc(tech)}</span></li>")
    values = {
        "title": esc(title), "case_id": esc(case_id), "incident_type": esc(data["incident_type"]),
        "verdict": esc(data["verdict"]), "severity": esc(data["severity"]), "confidence": f"{data['confidence']:.2f}",
        "analyzed_at": esc(analysis.get("analyzed_at", "unknown")), "summary": esc(data["summary"]),
        "findings": "".join(findings) or "<li>No evidence-backed findings were generated.</li>",
        "recommendations": "".join(f"<li>{esc(item)}</li>" for item in data["recommendations"]) or "<li>None recorded.</li>",
        "telemetry_gaps": "".join(f"<li>{esc(item)}</li>" for item in data["telemetry_gaps"]) or "<li>None recorded.</li>",
    }
    return Template((TEMPLATE_DIR / "report.html.tmpl").read_text(encoding="utf-8")).substitute(values)


def render_report(manager: CaseManager, case_id: str, format_name: str, *, filename: str | None = None, known_mitre_ids: set[str] | None = None) -> Path:
    if format_name not in {"markdown", "html"}:
        raise ValueError("report format must be markdown or html")
    case = manager.read(case_id)
    analysis = manager.read_analysis(case_id)
    valid_ids = set(case.get("evidence_ids", []))
    evidence = EvidenceStore(manager.paths(case_id))
    evidence.verify_chain()
    for evidence_id in valid_ids:
        evidence.read(evidence_id)
    render = render_markdown if format_name == "markdown" else render_html
    text = render(case_id, case["title"], analysis, valid_ids, known_mitre_ids=known_mitre_ids)
    extension = "md" if format_name == "markdown" else "html"
    file_name = filename or f"report-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.{extension}"
    if Path(file_name).name != file_name or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}\.(?:md|html)", file_name):
        raise ValueError("report filename must be a simple .md or .html name")
    path = manager.paths(case_id).file(f"reports/{file_name}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
        if not text.endswith("\n"):
            handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    return path
