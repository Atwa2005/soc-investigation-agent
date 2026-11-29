"""Optional Windows EVTX parser. Install the 'evtx' extra to enable it."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

MAX_XML_RECORD_BYTES = 1_048_576
NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def parse_evtx(path: str | Path, *, max_records: int = 50_000) -> list[dict[str, Any]]:
    try:
        from Evtx.Evtx import Evtx
    except ImportError as exc:
        raise RuntimeError("EVTX support requires the optional dependency: pip install -e '.[evtx]'") from exc
    records: list[dict[str, Any]] = []
    with Evtx(str(path)) as log:
        for record in log.records():
            xml = record.xml()
            if len(xml.encode("utf-8")) > MAX_XML_RECORD_BYTES:
                continue
            records.append(_event_xml_to_dict(xml))
            if len(records) > max_records:
                raise ValueError("EVTX input exceeds the record-count limit")
    return records


def _event_xml_to_dict(xml: str) -> dict[str, Any]:
    root = ET.fromstring(xml)
    system = root.find("e:System", NS)
    event_data = root.find("e:EventData", NS)
    values: dict[str, Any] = {}
    if system is not None:
        provider = system.find("e:Provider", NS)
        event_id = system.find("e:EventID", NS)
        time_created = system.find("e:TimeCreated", NS)
        computer = system.find("e:Computer", NS)
        channel = system.find("e:Channel", NS)
        if time_created is not None:
            values["timestamp"] = time_created.attrib.get("SystemTime")
        if provider is not None:
            values["provider"] = provider.attrib.get("Name")
        if event_id is not None:
            values["event_id"] = event_id.text
        if computer is not None:
            values["host"] = computer.text
        if channel is not None:
            values["channel"] = channel.text
    if event_data is not None:
        for item in event_data.findall("e:Data", NS):
            name = item.attrib.get("Name") or f"Data{len(values)}"
            values[name] = item.text or ""
    return values
