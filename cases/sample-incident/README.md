# Synthetic Sample Incident

Training-only source fixture for a sign-in risk alert involving `demo.user@example.invalid`. All names, IPs, timestamps, event IDs, and records are synthetic. One inventory record asserts an approved egress match, but the fixture contains no source-of-truth CIDR validation or device-compliance attestation. No live tenant was queried and no response action was performed.

Treat the alert as a **lead pending independent validation**. Use this example to preserve raw evidence, document telemetry gaps, and distinguish an alert from confirmed compromise or a validated false positive. Create a runtime case with the commands in `cases/README.md` before analysis.
