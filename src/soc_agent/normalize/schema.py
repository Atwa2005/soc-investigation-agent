"""Common defensive event schema for Wazuh, Elastic, Splunk, CSV, and JSON."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any


@dataclass(frozen=True)
class NormalizedEvent:
    timestamp: str
    source: str
    event_type: str
    severity: str
    message: str
    user: str | None
    host: str | None
    source_ip: str | None
    destination_ip: str | None
    event_id: str | None
    fields: dict[str, Any]
    time_assumption: str | None = None
    evidence_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, sort_keys=True)


def normalize_timestamp(value: Any) -> tuple[str, str | None]:
    if value is None or str(value).strip() == "":
        raise ValueError("event has no timestamp")
    raw = str(value).strip()
    try:
        numeric = float(raw)
    except ValueError:
        numeric = None
    if numeric is not None:
        if abs(numeric) >= 100_000_000_000:
            numeric /= 1000
        stamp = datetime.fromtimestamp(numeric, timezone.utc)
        return stamp.isoformat(timespec="seconds").replace("+00:00", "Z"), None
    candidate = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    stamp = datetime.fromisoformat(candidate)
    assumption = None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
        assumption = "naive_timestamp_assumed_utc"
    return stamp.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"), assumption


def _value(record: dict[str, Any], *keys: str) -> Any:
    flattened = _flatten(record)
    for key in keys:
        value = flattened.get(key.casefold())
        if value not in (None, "", [], {}):
            return value
    return None


def _flatten(value: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    output: dict[str, Any] = {}
    for key, item in value.items():
        name = f"{prefix}.{key}" if prefix else str(key)
        output[name.casefold()] = item
        if isinstance(item, dict):
            output.update(_flatten(item, name))
    return output


def _text(value: Any, max_chars: int = 8_000) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True)
    return str(value)[:max_chars]


def _severity(value: Any) -> str:
    labels = {"informational": "informational", "info": "informational", "low": "low", "medium": "medium", "moderate": "medium", "high": "high", "critical": "critical", "severe": "critical"}
    text = str(value or "").strip().casefold()
    if text in labels:
        return labels[text]
    try:
        number = float(value)
    except (TypeError, ValueError):
        return "unknown"
    # Wazuh level is 0-16; Elastic numeric risk is commonly 0-100.
    if number > 16:
        return "informational" if number < 20 else "low" if number < 40 else "medium" if number < 70 else "high" if number < 90 else "critical"
    return "informational" if number <= 2 else "low" if number <= 5 else "medium" if number <= 8 else "high" if number <= 12 else "critical"


def normalize_event(record: dict[str, Any], source: str = "unknown") -> NormalizedEvent:
    if not isinstance(record, dict):
        raise ValueError("event record must be a JSON object")
    # Vendor field aliases are normalized here; original content stays in evidence storage.
    timestamp_raw = _value(record, "@timestamp", "timestamp", "_time", "event.created", "time", "eventTime", "date")
    timestamp, assumption = normalize_timestamp(timestamp_raw)
    event_type = _text(_value(record, "event.action", "event_type", "event.category", "rule.description", "signature", "operation", "EventID", "event.name", "action") or "security-event", 200)
    message = _text(_value(record, "message", "full_log", "_raw", "description", "rule.description", "event.original", "note") or event_type)
    severity = _severity(_value(record, "event.severity", "severity", "rule.level", "level", "risk_score", "risk"))
    event_source = _text(_value(record, "event.dataset", "source", "vendor", "provider") or source, 80)
    user = _value(record, "user.name", "user", "username", "userName", "account", "data.srcuser", "winlog.event_data.TargetUserName")
    host = _value(record, "host.name", "host", "hostname", "agent.name", "agent_name", "device", "Computer")
    source_ip = _value(record, "source.ip", "source_ip", "src_ip", "src", "data.srcip", "srcip", "client.ip")
    destination_ip = _value(record, "destination.ip", "destination_ip", "dest_ip", "dest", "data.dstip", "dstip")
    event_id = _value(record, "event.id", "event_id", "rule.id", "id", "_cd", "uuid")
    ignored = {"message", "full_log", "_raw", "event.original", "authorization", "password", "token", "secret", "api_key"}
    fields = {str(k): v for k, v in record.items() if str(k).casefold() not in ignored}
    return NormalizedEvent(timestamp, event_source, event_type, severity, message, _optional_text(user), _optional_text(host), _optional_text(source_ip), _optional_text(destination_ip), _optional_text(event_id), fields, assumption)


def _optional_text(value: Any) -> str | None:
    return _text(value, 512) if value not in (None, "") else None
