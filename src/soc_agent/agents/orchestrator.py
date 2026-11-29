"""Deterministic orchestration with optional constrained LLM summarization."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from soc_agent.case.manager import CaseManager
from soc_agent.case.state import CaseState
from soc_agent.config import Config
from soc_agent.evidence.store import EvidenceStore
from soc_agent.guardrails.injection import build_analysis_messages
from soc_agent.ingest.jsonl import parse_jsonl
from soc_agent.llm.base import LLMProvider
from soc_agent.memory.retrieval import MemoryStore
from soc_agent.normalize.schema import NormalizedEvent
from soc_agent.router import route_case
from soc_agent.skills.loader import KnowledgeLoader
from soc_agent.tools.enrich import MitreCatalog
from .schemas import validate_analysis

SEVERITY_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4, "unknown": 0}


class Orchestrator:
    def __init__(self, config: Config, *, provider: LLMProvider | None = None, memory: MemoryStore | None = None, mitre_catalog: MitreCatalog | None = None):
        self.config = config
        self.manager = CaseManager(config.cases_root)
        self.provider = provider
        self.memory = memory or MemoryStore(config.db_path)
        self.knowledge = KnowledgeLoader(config.project_root)
        self.mitre_catalog = mitre_catalog

    def analyze(self, case_id: str) -> dict[str, Any]:
        case = self.manager.read(case_id)
        if case["state"] != CaseState.READY.value:
            raise ValueError(f"case must be ready before analysis; current state is {case['state']}")
        paths = self.manager.paths(case_id)
        store = EvidenceStore(paths)
        store.verify_chain()
        allowed_ids = set(case.get("evidence_ids", []))
        for evidence_id in allowed_ids:
            store.read(evidence_id)
        events_path = paths.file("events.jsonl")
        if not events_path.is_file():
            raise ValueError("case has no normalized event index")
        events = parse_jsonl(events_path.read_text(encoding="utf-8"))
        if any(event.get("evidence_id") not in allowed_ids for event in events):
            raise ValueError("normalized event references evidence not registered to this case")
        if not events:
            raise ValueError("case has no normalized events")

        self.manager.transition(case_id, CaseState.ANALYZING.value, reason="deterministic route and evidence validation")
        committed = False
        try:
            route = route_case(events)
            playbook = self.knowledge.load_playbook(route.playbook)
            evidence_ids = sorted(allowed_ids)
            known_mitre = set(self.mitre_catalog.techniques) if self.mitre_catalog else set()
            memory_query = f"{route.incident_type} {route.matched_rules} {' '.join(str(event.get('event_type', '')) for event in events)}"
            knowledge_hits = self.memory.search(memory_query, limit=5)
            similar_cases = self.memory.similar_cases(memory_query, limit=3, exclude_case_id=case_id)
            false_positive_signature = self.memory.case_signature(route.incident_type, events)
            previous_false_positive = self.memory.check_false_positive(false_positive_signature)
            retrieved = "\n\n".join(f"### {item['title']} ({item['source']})\n{item['excerpt']}" for item in knowledge_hits)
            retrieved += "\n\n".join(f"\nPrior case {item['case_id']} ({item['verdict']}): {item['summary']}" for item in similar_cases)
            if previous_false_positive:
                retrieved += f"\nHistorical false-positive signature match ({previous_false_positive['hits']} prior hit(s)): {previous_false_positive['description']}. This is context only; validate current evidence independently."
            context = playbook + ("\n\nRetrieved analyst knowledge:\n" + retrieved if retrieved else "")
            if self.provider is None:
                raw = self._deterministic_analysis(route.to_dict(), events)
                provider_name = "deterministic"
            else:
                system, user = build_analysis_messages(case_id=case_id, route=route.to_dict(), playbook=context, events=events, evidence_ids=evidence_ids, known_mitre_ids=sorted(known_mitre))
                output_budget = getattr(self.provider, "max_tokens", min(1_500, self.config.token_budget // 4))
                if (len(system) + len(user)) // 4 > self.config.token_budget - output_budget:
                    raise ValueError("analysis context exceeds configured token budget; narrow or split the case evidence")
                raw = self.provider.analyze(system, user)
                provider_name = type(self.provider).__name__
            validated = validate_analysis(raw, allowed_ids, known_mitre_ids=known_mitre, expected_incident_type=route.incident_type)
            for finding in validated["findings"]:
                for evidence_id in finding["evidence_ids"]:
                    store.read(evidence_id)
            result = {
                **validated,
                "route": route.to_dict(),
                "analyzed_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
                "provider": provider_name,
                "evidence_chain": store.verify_chain(),
                "memory": {"similar_case_ids": [item["case_id"] for item in similar_cases], "false_positive_signature": false_positive_signature, "historical_false_positive": bool(previous_false_positive)},
            }
            self.manager.save_analysis(case_id, result)
            self.manager.transition(case_id, CaseState.REVIEW.value, reason=f"{validated['verdict']} requires analyst review")
            committed = True
            try:
                self.memory.after_verdict(case_id, route.incident_type, validated["summary"], validated["verdict"], [item for finding in validated["findings"] for item in finding["evidence_ids"]])
            except Exception as exc:
                result["learning_warning"] = f"analysis committed; learning hook failed: {type(exc).__name__}"
                self.manager.save_analysis(case_id, result)
            return result
        except Exception:
            latest = self.manager.read(case_id)
            if not committed and latest["state"] == CaseState.ANALYZING.value:
                self.manager.transition(case_id, CaseState.READY.value, reason="analysis failed validation or provider request; no verdict committed")
            raise

    @staticmethod
    def _deterministic_analysis(route: dict[str, Any], events: list[dict[str, Any]]) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        for event in events:
            evidence_id = event.get("evidence_id")
            if not isinstance(evidence_id, str):
                continue
            event_severity = event.get("severity", "unknown")
            text = f"{event.get('event_type', '')} {event.get('message', '')}".casefold()
            matched = any(phrase in text for phrase in route.get("matched_rules", []))
            if route["incident_type"] == "general-triage" and event_severity not in {"high", "critical"}:
                continue
            if not matched and event_severity not in {"high", "critical"}:
                continue
            severity = event_severity if event_severity in SEVERITY_ORDER and event_severity != "unknown" else "informational"
            findings.append({
                "title": (str(event.get("event_type") or "Security signal") if event.get("event_type") not in {"unknown", "security-event"} else str(route["incident_type"]).replace("-", " ").title())[:300],
                "description": ("Telemetry record reports: " + str(event.get("message") or "No event message supplied")[:2_000] + " Corroboration is required before confirming impact."),
                "severity": severity,
                "evidence_ids": [evidence_id],
                "mitre_techniques": [],
            })
            if len(findings) >= 100:
                break
        severity = max((item["severity"] for item in findings), key=lambda item: SEVERITY_ORDER[item], default="informational")
        sources = sorted({str(event.get("source", "unknown")) for event in events})
        source_labels = {source.casefold() for source in sources}
        gaps = []
        if len(sources) < 2:
            gaps.append("Only one telemetry source is present; independent corroboration is unavailable in this case data.")
        if not any(any(marker in source for marker in ("endpoint", "edr", "mdm", "device")) for source in source_labels):
            gaps.append("Independent endpoint or device-attestation telemetry is absent; device compliance is unverified.")
        if not any(any(marker in source for marker in ("session", "token")) for source in source_labels):
            gaps.append("Identity session and token telemetry is absent; session continuity and revocation are unverified.")
        gaps.append("Source coverage and export completeness were not independently verified; a partial export cannot establish a clean result.")
        gaps.append("No response action was executed; analyst authorization and service-owner coordination are required for containment.")
        verdict = "lead" if findings else "observation"
        summary = f"Rule-based triage routed {len(events)} event(s) to {route['incident_type']}. {len(findings)} event(s) meet a review-signal rule; this is not confirmation of compromise. Sources: {', '.join(sources)}."
        recommendation = "Review the cited raw evidence, verify source coverage, and correlate independent identity, endpoint, network, or cloud telemetry before changing verdict."
        return {"summary": summary, "incident_type": route["incident_type"], "verdict": verdict, "severity": severity, "confidence": min(0.55, float(route["confidence"])), "findings": findings, "recommendations": [recommendation], "telemetry_gaps": gaps}
