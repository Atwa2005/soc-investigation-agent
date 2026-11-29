# Runtime Architecture

## Control flow

`CLI → confined Case Manager → Ingestion → Normalization → Evidence Store → Rule Router → bounded Knowledge Loader → optional JSON-only LLM → schema and Evidence-ID validation → case state update → structured report renderer`

The offline path is deterministic. Models can summarize the same bounded, redacted evidence but cannot change case state, invent evidence, run queries, or execute containment.

## Trust boundaries

- Input files and event fields are untrusted data. Parsers enforce file/record limits; prompt construction wraps escaped, redacted event JSON in explicit data delimiters.
- Case-relative paths are validated against a configured root; absolute paths, traversal, and symlink escapes are rejected.
- Original evidence is stored by content hash. A hash-linked append-only custody log can be verified before use.
- Model findings require one or more existing Evidence IDs. Schema, size, severity, confidence, and evidence-reference validation runs before a case update.
- SIEM query adapters are read-only and require time-bounded requests. Third-party indicator lookups require an explicit, expiring, single-use approval.
- External command execution is disabled by default. The sandbox helper fails closed unless Bubblewrap is available and the executable is explicitly allowlisted.

## State machine

`new → ingesting → ready → analyzing → review → closed`

`review` can return to `ready` for more evidence. A response approval is recorded separately from case state; this project does not execute account disables, host isolation, or other containment actions.

## Data layout

- `cases/<case-id>/case.json`: current state, title, timestamps, and version.
- `cases/<case-id>/evidence/objects/<evidence-id>.json`: immutable original records.
- `cases/<case-id>/evidence/custody.jsonl`: hash-linked custody entries.
- `cases/<case-id>/events.jsonl`: normalized event index.
- `cases/<case-id>/analysis.json`: validated structured analysis.
- `data/soc_agent.sqlite3`: FTS knowledge, feedback, false-positive signatures, approvals, and imported legacy learning records.
