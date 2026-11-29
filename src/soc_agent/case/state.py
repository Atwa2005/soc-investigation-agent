"""Small explicit case lifecycle state machine."""
from __future__ import annotations

from enum import StrEnum


class CaseState(StrEnum):
    NEW = "new"
    INGESTING = "ingesting"
    READY = "ready"
    ANALYZING = "analyzing"
    REVIEW = "review"
    CLOSED = "closed"


TRANSITIONS: dict[CaseState, frozenset[CaseState]] = {
    CaseState.NEW: frozenset({CaseState.INGESTING, CaseState.CLOSED}),
    CaseState.INGESTING: frozenset({CaseState.READY, CaseState.NEW}),
    CaseState.READY: frozenset({CaseState.INGESTING, CaseState.ANALYZING, CaseState.CLOSED}),
    CaseState.ANALYZING: frozenset({CaseState.REVIEW, CaseState.READY}),
    CaseState.REVIEW: frozenset({CaseState.READY, CaseState.CLOSED}),
    CaseState.CLOSED: frozenset(),
}


def transition(current: str | CaseState, requested: str | CaseState) -> CaseState:
    try:
        source, target = CaseState(current), CaseState(requested)
    except ValueError as exc:
        raise ValueError("unknown case state") from exc
    if target not in TRANSITIONS[source]:
        raise ValueError(f"invalid case transition: {source.value} -> {target.value}")
    return target
