"""Deterministic incident-class routing; no model call controls this stage."""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from typing import Any


RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("mfa-fatigue", ("mfa fatigue", "mfa prompt", "authentication challenge", "push denied", "push approved")),
    ("mailbox-rule-abuse", ("inboxrule", "inbox rule", "mailbox forwarding", "mailbox rule", "external forwarding")),
    ("oauth-consent", ("oauth consent", "app consent", "service principal consent", "delegated permission grant")),
    ("cloud-iam-abuse", ("iam policy", "access key created", "assume role", "service principal", "cloud iam")),
    ("privilege-escalation", ("role assignment", "privilege escalation", "admin role", "added to privileged", "elevation")),
    ("suspicious-powershell", ("powershell", "pwsh.exe", "encodedcommand", "script block")),
    ("lateral-movement", ("lateral movement", "remote service", "remote logon", "psexec", "winrm", "smb logon")),
    ("data-exfiltration", ("exfiltration", "data export", "bulk download", "bytes transferred", "large download")),
    ("persistence", ("scheduled task", "startup item", "new service", "persistence", "mailbox rule created")),
    ("impossible-travel", ("impossible travel", "unfamiliar location", "new country sign-in", "travel anomaly")),
    ("account-takeover", ("account takeover", "credential reset", "recovery factor changed", "session hijack")),
    ("suspicious-login", ("sign-in", "signin", "login", "authentication", "failed logon", "risk-scored", "location anomaly")),
    ("phishing", ("phishing", "malicious attachment", "credential harvest", "reported email")),
)

PLAYBOOKS = {slug: slug for slug, _ in RULES}
PLAYBOOKS["general-triage"] = "general-triage"


@dataclass(frozen=True)
class Route:
    incident_type: str
    playbook: str
    confidence: float
    matched_rules: list[str]
    event_count: int
    signal_count: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def route_event(event: dict[str, Any]) -> tuple[str, list[str]]:
    text = " ".join(str(event.get(key, "")) for key in ("event_type", "message", "source")).casefold()
    for incident_type, phrases in RULES:
        matches = [phrase for phrase in phrases if phrase in text]
        if matches:
            return incident_type, matches
    return "general-triage", []


def route_case(events: list[dict[str, Any]]) -> Route:
    if not events:
        raise ValueError("cannot route a case without normalized events")
    votes: Counter[str] = Counter()
    matches: dict[str, set[str]] = {}
    for event in events:
        kind, phrases = route_event(event)
        votes[kind] += 1
        matches.setdefault(kind, set()).update(phrases)
    specific_votes = Counter({kind: count for kind, count in votes.items() if kind != "general-triage"})
    candidate_votes = specific_votes or votes
    incident_type = sorted(candidate_votes, key=lambda kind: (-candidate_votes[kind], kind))[0]
    count = votes[incident_type]
    confidence = round(min(0.95, 0.35 + 0.55 * count / len(events)) if incident_type != "general-triage" else 0.2, 2)
    return Route(incident_type, PLAYBOOKS[incident_type], confidence, sorted(matches[incident_type]), len(events), count)
