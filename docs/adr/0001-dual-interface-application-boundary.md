# ADR-0001: Dual-interface application boundary

## Status

Accepted; implemented incrementally.

## Context

Reviewed baseline: `d71989954458c4066356f4937a1f73c285238142`.

The existing runtime is synchronous and local-first. The CLI combines
presentation, composition, and some application logic. Cases and evidence
use filesystem storage; memory and approvals use SQLite.

The baseline had 35 passing tests in the maintainer's environment.
The review identified concurrency, consistency, and security limitations;
this decision does not declare those limitations resolved.

## Decision

CLI and GUI are first-class adapters over shared application services.

Increment 1 introduces CaseService.create and CaseService.read using the
existing CaseManager. build_case_service(config) is their composition point.

Services receive dependencies explicitly and do not import CLI or web
frameworks. They preserve metadata dictionaries and exception behavior.

CLI init and show use asyncio.run. Future async adapters await services
directly. The GUI must not execute CLI commands through subprocesses.

Other commands remain unchanged until their services are extracted.

## Proposed GUI stack

Use FastAPI, Jinja2, HTMX, and locally packaged CSS and JavaScript.
Declare required Python web dependencies explicitly in an optional gui extra.
HTMX is a locally packaged browser asset, not a required Python dependency.

CLI-only installation and startup must not require the GUI stack.
No mandatory Node.js production runtime or runtime CDN is permitted.

No GUI dependencies or web implementation are added in Increment 1.

## Local-first deployment and security

The future web server binds to 127.0.0.1 by default.
Loopback binding does not replace authentication.

Browser case access requires authentication. Remote access requires an
explicit secured configuration with authentication, authorization, and
transport protection.

State-changing browser requests require CSRF protection. Uploaded data
must be validated and bounded. Untrusted content must be escaped when
rendered, and secrets must not appear in frontend responses.

Neither adapter may bypass evidence validation, approvals, or egress policy.
Web identity must come from authentication, not an actor request parameter.
LLM output cannot authorize or execute containment.

Existing IOC enrichment requires approval. This is not a claim that every
existing outbound request uses ApprovalStore.

These web protections are requirements for subsequent increments, not
implemented protections in Increment 1.

## Storage ownership

Both adapters use the same configured case root and SQLite storage.

CaseManager owns case metadata and lifecycle operations.
EvidenceStore owns evidence objects and custody records.
The ingestion pipeline owns normalized event and timeline writes.
The report renderer owns report-file generation.
MemoryStore and ApprovalStore retain their existing database responsibilities.

CaseService delegates create/read to CaseManager and does not introduce
another database or change case storage formats.

## Backward compatibility

Preserve soc-agent, python -m soc_agent, commands, flags, JSON output,
exit behavior, environment names, and direct Config construction.

Preserve synchronous public clients, evidence identifiers and validation,
approval workflows, and default deterministic/offline operation.

Python 3.13 is not made mandatory in this increment.

## Concurrency and lifecycle limitations

asyncio.to_thread offloads create/read calls but adds no locking,
transactions, cross-process coordination, or rollback.

Atomic replacement of a metadata file does not serialize case creation.
Concurrent creation can race; a reliable duplicate error is not guaranteed
for overlapping operations.

CaseManager construction still initializes directories synchronously.
Future async adapters must account for that startup lifecycle.

Cancelling an await does not guarantee termination of a worker operation.
Async consumers use services directly, not the synchronous CLI bridge.

Coordinated writes and recovery must be established before enabling
concurrent browser mutations.

## Consequences

Case operations become reusable without rewriting the existing runtime.
Shared-storage tests verify CLI/service parity; GUI parity needs web tests.

Shared services reduce duplication but do not alone establish authorization
or complete investigation consistency.

CLI init/show incur event-loop and worker-thread overhead. No latency
guarantee is claimed without measurement.

Threat Intelligence remains the first major new domain subsystem.
