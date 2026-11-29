"""Command-line interface for the deterministic SOC investigation runtime."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from soc_agent.agents.orchestrator import Orchestrator
from soc_agent.application.composition import build_case_service
from soc_agent.case.manager import CaseManager
from soc_agent.case.state import CaseState
from soc_agent.config import Config
from soc_agent.evidence.store import EvidenceStore
from soc_agent.guardrails.approval import ApprovalStore
from soc_agent.ingest.loader import load_records
from soc_agent.ingest.pipeline import ingest_records
from soc_agent.llm.factory import create_provider
from soc_agent.memory.retrieval import MemoryStore
from soc_agent.normalize.schema import normalize_event
from soc_agent.report.render import render_report
from soc_agent.tools.enrich import AbuseIPDBClient, MitreCatalog, VirusTotalClient, validate_ioc
from soc_agent.tools.query import ElasticClient, SplunkClient, TimeBoundedQuery, WazuhIndexerClient


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="soc-agent", description="Local-first, evidence-grounded SOC case workflow")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create a confined case workspace")
    init.add_argument("--case", required=True, dest="case_id")
    init.add_argument("--title", required=True)

    ingest = sub.add_parser("ingest", help="ingest JSONL, CSV, Wazuh JSON, or EVTX evidence")
    ingest.add_argument("case_id")
    ingest.add_argument("source", type=Path)
    ingest.add_argument("--format", choices=("auto", "jsonl", "csv", "wazuh", "json", "evtx"), default="auto")

    query = sub.add_parser("query", help="run a bounded read-only SIEM query and ingest its results")
    query.add_argument("case_id")
    query.add_argument("--provider", choices=("wazuh", "elastic", "splunk"), required=True)
    query.add_argument("--query", required=True)
    query.add_argument("--start", required=True, help="ISO-8601 timestamp with UTC offset")
    query.add_argument("--end", required=True, help="ISO-8601 timestamp with UTC offset")
    query.add_argument("--limit", type=int, default=500)
    query.add_argument("--index", default="wazuh-alerts-*")

    analyze = sub.add_parser("analyze", help="route and validate a case; LLM use is opt-in")
    analyze.add_argument("case_id")

    report = sub.add_parser("report", help="render Markdown or HTML from validated structured analysis")
    report.add_argument("case_id")
    report.add_argument("--format", choices=("markdown", "html"), default="markdown")
    report.add_argument("--filename")

    timeline = sub.add_parser("timeline", help="show the case timeline in event-time order")
    timeline.add_argument("case_id")

    for name, help_text in (("show", "show case metadata"), ("verify-evidence", "verify Evidence IDs and the custody hash chain"), ("resume", "return a reviewed case to ready for further evidence"), ("close", "close a case after analyst review")):
        command = sub.add_parser(name, help=help_text)
        command.add_argument("case_id")

    approval = sub.add_parser("request-approval", help="request a one-use approval for external IOC lookup")
    approval.add_argument("--action", choices=tuple(sorted(ApprovalStore.ALLOWED_ACTIONS)), default="external_indicator_lookup")
    approval.add_argument("--kind", choices=("ip", "domain", "hash"))
    approval.add_argument("--indicator")
    approval.add_argument("--resource", help="exact response-action scope; required for non-enrichment approvals")
    approval.add_argument("--actor", required=True)

    decide = sub.add_parser("approve", help="approve or reject a pending external lookup")
    decide.add_argument("approval_id")
    decide.add_argument("--decision", choices=("approve", "reject"), required=True)
    decide.add_argument("--actor", required=True)
    decide.add_argument("--reason", required=True)

    enrich = sub.add_parser("enrich", help="perform an approved read-only external IOC lookup")
    enrich.add_argument("case_id")
    enrich.add_argument("--provider", choices=("virustotal", "abuseipdb"), required=True)
    enrich.add_argument("--kind", choices=("ip", "domain", "hash"), required=True)
    enrich.add_argument("--indicator", required=True)
    enrich.add_argument("--approval-id", required=True)

    triage = sub.add_parser("triage", help="record human triage feedback for learning")
    triage.add_argument("case_id")
    triage.add_argument("--feedback", choices=("accepted", "duplicate", "informative", "false_positive"), required=True)
    triage.add_argument("--notes", required=True)
    triage.add_argument("--actor", required=True)

    index = sub.add_parser("index-knowledge", help="index curated playbooks and checklists into local FTS5")
    index.add_argument("--rebuild", action="store_true", help="rebuild index from current curated knowledge")

    mitre = sub.add_parser("mitre", help="look up a technique in a supplied MITRE ATT&CK STIX bundle")
    mitre.add_argument("technique_id")
    mitre.add_argument("--bundle", type=Path)
    return parser


def _json(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True, default=str))


def _mitre(config: Config, explicit: Path | None = None) -> MitreCatalog | None:
    bundle = explicit or config.mitre_bundle_path
    return MitreCatalog(bundle) if bundle else None


def _siem_query(args: argparse.Namespace, config: Config) -> list[dict[str, Any]]:
    request = TimeBoundedQuery(args.query, args.start, args.end, args.limit)
    if args.provider == "wazuh":
        base = config.secret("WAZUH_INDEXER_BASE_URL")
        api_key = config.secret("WAZUH_INDEXER_API_KEY")
        username = config.secret("WAZUH_INDEXER_USERNAME")
        password = config.secret("WAZUH_INDEXER_PASSWORD")
        if not base:
            raise ValueError("WAZUH_INDEXER_BASE_URL is required")
        client = WazuhIndexerClient(base, api_key, username=username, password=password, timeout=config.request_timeout)
        return client.search_alerts(request, args.index)
    if args.provider == "elastic":
        base, key = config.secret("ELASTIC_BASE_URL"), config.secret("ELASTIC_API_KEY")
        if not base or not key:
            raise ValueError("ELASTIC_BASE_URL and ELASTIC_API_KEY are required")
        return ElasticClient(base, key, timeout=config.request_timeout).search(args.index, request)
    base, token = config.secret("SPLUNK_BASE_URL"), config.secret("SPLUNK_TOKEN")
    if not base or not token:
        raise ValueError("SPLUNK_BASE_URL and SPLUNK_TOKEN are required")
    return SplunkClient(base, token, timeout=config.request_timeout).search(request)


def run(args: argparse.Namespace, config: Config) -> int:
    manager = CaseManager(config.cases_root)
    memory = MemoryStore(config.db_path)
    if args.command == "init":
        case_service = build_case_service(config)
        case = asyncio.run(case_service.create(args.case_id, args.title))
        _json(case)
        return 0
    if args.command == "ingest":
        records = load_records(args.source, args.format, config)
        _json(ingest_records(manager, args.case_id, records, source=args.source.name))
        return 0
    if args.command == "query":
        records = _siem_query(args, config)
        if not records:
            _json({"case_id": args.case_id, "provider": args.provider, "records": 0, "status": "no_results"})
            return 0
        _json(ingest_records(manager, args.case_id, records, source=f"siem:{args.provider}"))
        return 0
    if args.command == "analyze":
        memory.index_project_knowledge(config.project_root)
        provider = create_provider(config)
        result = Orchestrator(config, provider=provider, memory=memory, mitre_catalog=_mitre(config)).analyze(args.case_id)
        _json(result)
        return 0
    if args.command == "report":
        catalog = _mitre(config)
        path = render_report(manager, args.case_id, args.format, filename=args.filename, known_mitre_ids=set(catalog.techniques) if catalog else set())
        _json({"status": "written", "path": str(path)})
        return 0
    if args.command == "timeline":
        path = manager.paths(args.case_id).file("timelines/timeline.jsonl")
        if not path.is_file():
            _json({"case_id": args.case_id, "events": []})
        else:
            from soc_agent.ingest.jsonl import parse_jsonl
            _json({"case_id": args.case_id, "events": parse_jsonl(path.read_text(encoding="utf-8"))})
        return 0
    if args.command == "show":
        case_service = build_case_service(config)
        _json(asyncio.run(case_service.read(args.case_id)))
        return 0
    if args.command == "verify-evidence":
        case = manager.read(args.case_id)
        store = EvidenceStore(manager.paths(args.case_id))
        chain = store.verify_chain()
        for evidence_id in case.get("evidence_ids", []):
            store.read(evidence_id)
        _json({"valid": True, "registered_evidence": len(case.get("evidence_ids", [])), "custody": chain})
        return 0
    if args.command == "resume":
        _json(manager.transition(args.case_id, CaseState.READY.value, reason="analyst requested further evidence collection"))
        return 0
    if args.command == "close":
        _json(manager.transition(args.case_id, CaseState.CLOSED.value, reason="analyst closed case"))
        return 0
    if args.command == "request-approval":
        if args.action == "external_indicator_lookup":
            if not args.indicator or not args.kind:
                raise ValueError("external lookup approval requires --kind and --indicator")
            resource = validate_ioc(args.indicator, args.kind)
        else:
            if not args.resource:
                raise ValueError("response-action approval requires an exact --resource scope")
            resource = args.resource
        _json(ApprovalStore(config.db_path).request(args.action, resource, requested_by=args.actor))
        return 0
    if args.command == "approve":
        _json(ApprovalStore(config.db_path).decide(args.approval_id, approved=args.decision == "approve", actor=args.actor, reason=args.reason))
        return 0
    if args.command == "enrich":
        indicator = validate_ioc(args.indicator, args.kind)
        approvals = ApprovalStore(config.db_path)
        if args.provider == "virustotal":
            key = config.secret("VIRUSTOTAL_API_KEY")
            if not key:
                raise ValueError("VIRUSTOTAL_API_KEY is required")
            if not args.kind in {"ip", "domain", "hash"}:
                raise ValueError("VirusTotal supports IP, domain, and file hash lookup")
            data = VirusTotalClient(key, timeout=config.request_timeout).lookup(indicator, args.kind, approval_id=args.approval_id, approvals=approvals)
        else:
            if args.kind != "ip":
                raise ValueError("AbuseIPDB supports IP address lookup only")
            key = config.secret("ABUSEIPDB_API_KEY")
            if not key:
                raise ValueError("ABUSEIPDB_API_KEY is required")
            data = AbuseIPDBClient(key, timeout=config.request_timeout).lookup_ip(indicator, approval_id=args.approval_id, approvals=approvals)
        data.update({"timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"), "event_type": "approved_reputation_lookup", "severity": "unknown", "message": "Approved external reputation metadata; interpret as context, not proof."})
        _json(ingest_records(manager, args.case_id, [data], source=f"enrichment:{args.provider}"))
        return 0
    if args.command == "triage":
        case = manager.read(args.case_id)
        if case["state"] != CaseState.REVIEW.value:
            raise ValueError("human triage feedback requires a case in review state")
        analysis = manager.read_analysis(args.case_id)
        signature = None
        if args.feedback == "false_positive":
            event_path = manager.paths(args.case_id).file("events.jsonl")
            from soc_agent.ingest.jsonl import parse_jsonl
            events = parse_jsonl(event_path.read_text(encoding="utf-8"))
            signature = memory.case_signature(analysis["incident_type"], events)
        memory.after_triage(args.case_id, args.feedback, args.notes, provenance={"actor": args.actor})
        if signature:
            memory.on_false_positive(signature, analysis["incident_type"], args.notes)
        _json({"case_id": args.case_id, "feedback": args.feedback, "analysis_verdict": analysis["verdict"], "false_positive_signature": signature, "stored": True})
        return 0
    if args.command == "index-knowledge":
        _json(memory.index_project_knowledge(config.project_root))
        return 0
    if args.command == "mitre":
        catalog = _mitre(config, args.bundle)
        if catalog is None:
            raise ValueError("supply --bundle or set SOC_AGENT_MITRE_BUNDLE")
        result = catalog.lookup(args.technique_id)
        _json({"technique": result})
        return 0 if result else 1
    raise ValueError("unknown command")


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        config = Config.from_env()
        return run(args, config)
    except (ValueError, FileNotFoundError, FileExistsError, PermissionError, KeyError, RuntimeError, OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"status": "error", "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
