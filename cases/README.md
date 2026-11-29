# Case Workspaces

Create cases with the Python runtime so each case receives validated metadata, a state history, and the required evidence folders:

```sh
soc-agent init --case training-002 --title "Synthetic sign-in review"
soc-agent ingest training-002 cases/sample-incident/evidence/events.jsonl --format jsonl
soc-agent analyze training-002
soc-agent report training-002 --format markdown
```

Use unique case IDs that do not contain paths. The `sample-incident/` directory is a synthetic source fixture and analyst note set; it is not itself a runtime-managed case. Never treat its records as live detections or production evidence.
