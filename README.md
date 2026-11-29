# SOC Investigation Agent

A deterministic, local-first incident investigation runtime. Python owns case state, ingestion, evidence identifiers, routing, approvals, validation, memory, and report rendering. Language models are optional summarizers; their output is schema-checked and cannot create evidence.

## Install

Python 3.11 or newer is required. The core runtime uses only the standard library.

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

On Windows PowerShell, create the environment with `py -3 -m venv .venv`, then activate with `.venv\Scripts\Activate.ps1`. For EVTX support, install the optional parser with `python -m pip install -e '.[evtx]'`.

## Start a local case

```sh
soc-agent init --case training-002 --title "Synthetic sign-in review"
soc-agent ingest training-002 cases/sample-incident/evidence/events.jsonl --format jsonl
soc-agent analyze training-002
soc-agent report training-002 --format markdown
```

Without installing the console command, run the same commands with `PYTHONPATH=src python3 -m soc_agent`. `soc-agent --help` lists all commands. The sample case is synthetic and its events are not connected to a live service.

## Runtime behavior

- Commands operate only inside the configured case root.
- The default analysis path is deterministic and offline. Optional OpenAI, Anthropic, and Ollama providers return strict JSON; invalid output or unknown Evidence IDs are rejected.
- Wazuh, Elastic, and Splunk query clients are read-only. VirusTotal and AbuseIPDB enrichment requires a one-time human approval for each indicator.
- Ingested evidence receives a content-derived Evidence ID and a hash-linked custody record. Original records remain separate from normalized events and analyst conclusions.
- Reports are rendered from validated structured JSON, never from free-form model prose.

## Configuration and security

Set only the provider values you use in your shell or secret manager. The runtime does not load `.env` automatically or print credentials. See [the architecture guide](docs/architecture.md) and [migration audit](docs/architecture-migration.md).

Run checks with:

```sh
python3 -m unittest discover -s tests -p 'test_*.py'
```
