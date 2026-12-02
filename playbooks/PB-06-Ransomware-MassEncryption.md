# Playbook 6: Ransomware & Mass File Encryption (`PB-06-RANSOM`)

## 1. Playbook Metadata

* **Playbook ID:** `PB-06-RANSOM`
* **Playbook Name:** Ransomware Execution, Mass File Encryption & Recovery Inhibition Response
* **Target Assets:** Windows 10 Endpoint (Wazuh Agent + Sysmon + Wazuh FIM)
* **Severity Mapping:**
  * **High (Wazuh Level 12):** Rule `100151` (Rapid File Modification/Renaming Burst via FIM)
  * **Critical / Emergency (Wazuh Level 13–15):** Rules `100152` (Ransom Note Creation), `100153` (Shadow Copy / Backup Deletion), `100154` (Boot Recovery Disabling), `100155` (Correlated Ransomware Impact Burst)
* **MITRE ATT&CK Mapping:**
  * **Tactics:** Impact (`TA0040`), Defense Evasion (`TA0005`)
  * **Techniques:** Data Encrypted for Impact (`T1486`), Inhibit System Recovery (`T1490`), Service Stop (`T1489`)
* **Triggering Wazuh Rule IDs:** `100151`, `100152`, `100153`, `100154`, `100155` (plus Wazuh `syscheck` FIM events)
* **Triggering Wazuh Rule Groups:** `ransomware`, `impact`, `syscheck`
* **SLA Targets:**
  * **MTTD:** < 1 minute
  * **MTTA:** < 1 minute (automated n8n + Ollama triage)
  * **MTTC:** < 2 minutes (automated emergency host isolation & process kill on confirmed impact)
  * **MTTR:** < 4 hours (clean re-image/restore from offline backup and verification)

---

## 2. NIST/SANS 6-Phase Execution Plan

### Phase 1 – Detection

1. **Wazuh Rule Triggers (`/var/ossec/etc/rules/local_rules.xml`):**
   * `100151`: High-frequency file modification/renaming burst detected by Wazuh FIM (`syscheck`) in user directories.
   * `100152`: Creation of common ransom note filenames (`README`, `DECRYPT`, `HOW_TO_RECOVER`) via Sysmon/FIM.
   * `100153`: Volume Shadow Copy or backup deletion attempts (`vssadmin`, `wmic`, `wbadmin`).
   * `100154`: Boot recovery inhibition (`bcdedit` disabling recovery/error handling).
   * `100155`: Composite correlation rule firing when mass file changes align with recovery inhibition or ransom note drops.
2. **Webhook Trigger:** Forward alerts matching `<group>ransomware,impact</group>` and `<level>12</level>` from `/var/ossec/etc/ossec.conf` to `http://<Ubuntu_Server_IP>:5678/webhook/wazuh-soc-ingest`.
3. **Key JSON Fields Extracted in n8n:** `rule.id`, `rule.level`, `rule.description`, `agent.id`, `agent.name`, `syscheck.path`, `data.win.eventdata.image`, `data.win.eventdata.commandLine`, `data.win.eventdata.processId`, `data.win.eventdata.hashes`, `data.win.eventdata.user`.

### Phase 2 – Triage & Enrichment

1. **IOC Extraction:** Extract the offending binary path, `processId`, SHA256 hash (if present), and any external IP/URL from `commandLine`.
2. **Threat Intelligence Enrichment:**
   * **VirusTotal:** Query `GET https://www.virustotal.com/api/v3/files/{{sha256}}` for binary reputation and ransomware family labels.
   * **AbuseIPDB:** If a remote C2/staging IP is present, query `GET https://api.abuseipdb.com/api/v2/check?ipAddress={{ip}}&maxAgeInDays=90`.
3. **False Positive Filtering:**
   * Exclude authorized backup software or bulk file sync clients (e.g., OneDrive, Veeam) on `100151` only when no recovery inhibition (`100153`/`100154`) or ransom note (`100152`) is present.
   * Treat `100152`–`100155` as high-confidence malicious by default.
4. **Local AI Triage (`Ollama / llama3`):** Submit normalized alert telemetry and VT/AbuseIPDB results to `http://<Windows11_IP>:11434/api/chat` for immediate severity confirmation and containment routing.

### Phase 3 – Containment

* **Automated Containment (Zero-Touch Emergency Execution):**
  * **Trigger Condition:** Rules `100152`, `100153`, `100154`, or `100155` AND `Ollama.verdict == "TRUE_POSITIVE"` AND `Ollama.confidence >= 85`.
  * **Action 1 (Emergency Process Kill):** Invoke Wazuh Active Response (`win-kill-proc`) to terminate `processId` immediately to halt active encryption.
  * **Action 2 (Emergency Network Isolation):** Invoke Wazuh Active Response (`win-isolate-host.ps1`) to block all inbound/outbound network traffic (including SMB) except Wazuh Manager telemetry, preventing lateral encryption of shared drives.
* **Human-in-the-Loop (HITL) Containment (Requires Analyst Approval):**
  * **Trigger Condition:** Standalone Rule `100151` (file modification burst without ransom notes or backup deletion) OR any alert with `Ollama.confidence < 85`.
  * **Action:** Send an urgent Telegram/Email approval card with buttons (`Isolate Host Now` / `Monitor & Investigate` / `False Positive`).
* **Escalation Rules:** Immediately page the **Incident Response Lead** and **Infrastructure Team** on any confirmed `PB-06` containment event to protect offline backups and shared file servers.

### Phase 4 – Eradication

Execute on the isolated Windows 10 host (Administrator PowerShell) after capturing volatile forensic artifacts if needed:

```powershell
# 1. Confirm encrypting process is terminated
Stop-Process -Id <MALICIOUS_PID> -Force -ErrorAction SilentlyContinue

# 2. Identify and quarantine the ransomware binary and ransom notes
Move-Item -Path "<MALICIOUS_BINARY_PATH>" -Destination "C:\IR_Quarantine\" -Force

# 3. Check and remove persistence mechanisms (Run keys / Scheduled Tasks)
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run", "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"
Get-ScheduledTask | Where-Object { $_.State -ne "Disabled" } | Select-Object TaskName, TaskPath

# 4. Run offline-capable Windows Defender scan
Start-MpScan -ScanType FullScan
```

*Note: For confirmed widespread encryption, full OS re-imaging is preferred over in-place cleanup.*

### Phase 5 – Recovery

1. **System Rebuild & Backup Restoration:** Re-image the Windows 10 endpoint from a trusted golden image and restore user data strictly from verified, immutable offline backups taken prior to the incident timestamp.
2. **Credential & Access Reset:** Rotate passwords for the affected user and any local/domain accounts active on the host before reconnecting to the network.
3. **Clean State Verification in Wazuh:** Re-enroll the Wazuh Agent, remove network isolation, and monitor Wazuh Discover for 60 minutes under `rule.groups:(ransomware OR impact OR persistence)` to confirm zero anomalous activity.

### Phase 6 – Post-Incident

1. **Automated TheHive Case Creation:** n8n creates a Severity 4 TheHive Case attaching the binary SHA256, affected paths, process tree, and Active Response isolation logs.
2. **AI-Assisted Incident Summary:** Trigger Ollama (`llama3`) to draft an executive impact summary and attack timeline from the TheHive case telemetry.
3. **Human Validation Checklist:**
   * [ ] Confirmed no SMB/network shares were encrypted from this host.
   * [ ] Verified offline backups are intact and uncorrupted.
   * [ ] Validated AI summary IOCs against raw Wazuh alerts.
4. **Detection Tuning:** Refine FIM watched directories (`syscheck`) to cover critical user folders while excluding high-churn temp caches.

---

## 3. n8n Workflow Blueprint (Node-by-Node)

1. **`Webhook` (`Wazuh_Alert_Ingest`):** `POST /wazuh-soc-ingest` (Header Auth `X-Wazuh-Token`).
2. **`Switch` (`Route_PB06`):** Matches `{{ $json.body.rule.groups.includes('ransomware') || $json.body.rule.groups.includes('impact') }}`.
3. **`Edit Fields` (`Normalize_PB06_Fields`):** Maps `rule_id`, `agent_id`, `agent_name`, `image`, `command_line`, `process_id`, `syscheck_path`, `sha256`, and `user`.
4. **`IF` (`Has_Hash_Or_IP`):** Checks if `sha256` or an external IP is present.
   * **True Branch (Parallel):** `HTTP Request` to VirusTotal (`/api/v3/files/{{sha256}}`) and AbuseIPDB (if IP found).
5. **`Merge` (`Combine_PB06_Context`):** Combines normalized alert fields with TI responses.
6. **`HTTP Request` (`Ollama_Llama3_Ransom_Triage`):** `POST http://<Windows11_IP>:11434/api/chat` (`model: llama3`, `format: json`, `temperature: 0.1`) with Section 5 System Prompt.
7. **`Code` (`Parse_Ollama_JSON`):** Parses strict JSON response (`verdict`, `confidence`, `severity`, `recommended_containment`).
8. **`IF` (`Emergency_Auto_Isolate_Gate`):**
   * Condition: `{{ ['100152','100153','100154','100155'].includes($('Normalize_PB06_Fields').item.json.rule_id) && $json.verdict === 'TRUE_POSITIVE' && $json.confidence >= 85 }}`
   * **True Branch:** Calls Wazuh Manager API (`PUT /active-response`) to run `win-kill-proc` AND `win-isolate-host.ps1`.
   * **False Branch:** Sends Telegram HITL approval card (`Wait` node) for analyst confirmation.
9. **`HTTP Request` (`Create_TheHive_Case_PB06`):** `POST http://<Ubuntu_IP>:9000/api/v1/case` (Severity 4, tags `["PB-06", "ransomware"]`).
10. **`Telegram` (`SOC_Emergency_Notification`):** Broadcasts isolation status and TheHive Case ID to SOC channel.

---

## 4. Automation Decision Matrix & Manual vs. Automated Table

| NIST Phase | Action | Execution Type | Tool Used | Justification |
| :--- | :--- | :--- | :--- | :--- |
| **Detection** | Detect FIM bursts, ransom notes, and recovery inhibition (`100151`–`100155`) | Fully Automated | Wazuh Agent + Sysmon + n8n | Ransomware encrypts files in seconds; real-time detection is mandatory. |
| **Triage & Enrichment** | Enrich hashes/IPs via VT/AbuseIPDB and classify impact risk | Fully Automated | n8n + VT/AbuseIPDB + Ollama (`llama3`) | Rapid offline AI triage confirms impact before human intervention. |
| **Containment** | Kill encrypting PID and isolate host on confirmed `100152`–`100155` | Fully Automated | Wazuh Active Response | Immediate isolation prevents lateral spread to shared drives. |
| **Containment** | Isolate host on standalone FIM burst (`100151`) or low-confidence alert | Semi-Automated with Approval | n8n Telegram HITL + Wazuh AR | Prevents self-DoS from legitimate bulk file operations. |
| **Eradication** | Quarantine binaries, audit persistence, and wipe/re-image host | Manual | PowerShell / IT Imaging | Ensures complete removal and forensic preservation. |
| **Recovery** | Restore clean offline backups, rotate credentials, un-isolate host | Manual | Backup System / Wazuh Dashboard | Requires verification of backup integrity and clean state. |
| **Post-Incident** | Open Severity 4 TheHive Case and draft AI incident timeline | Fully Automated | n8n + TheHive + Ollama (`llama3`) | Standardizes emergency documentation during high-stress IR. |
| **Post-Incident** | Validate report, confirm backup safety, and tune FIM rules | Manual | SOC Analyst + TheHive | Human verification prevents reporting inaccuracies. |

---

## 5. Dedicated Ollama (`llama3`) System Prompt

```text
You are a Senior Tier-2 SOC Analyst specializing in Ransomware and Impact incidents (MITRE ATT&CK TA0040, T1486, T1490).

Analyze ONLY the provided Wazuh alert JSON, FIM/Sysmon fields, and VirusTotal/AbuseIPDB results. Do not invent hashes, file paths, or threat actor names. Use "Unknown" for missing fields.

Evaluation Rules:
1. Rules 100152 (ransom note), 100153 (shadow/backup deletion), 100154 (boot recovery disabled), and 100155 (correlated burst) are CRITICAL TRUE_POSITIVE; set auto_isolate_host = true and auto_kill_process = true.
2. Rule 100151 (FIM modification burst alone) is SUSPICIOUS unless paired with malicious VT hash or recovery tampering; set requires_human_approval = true.

Respond ONLY with a single valid JSON object matching this schema:
{
  "verdict": "TRUE_POSITIVE | FALSE_POSITIVE | SUSPICIOUS",
  "confidence": <integer 0-100>,
  "severity": "LOW | MEDIUM | HIGH | CRITICAL",
  "ioc_summary": {
    "suspicious_process": "<string or Unknown>",
    "file_sha256": "<string or Unknown>",
    "affected_path": "<string or Unknown>",
    "threat_intel_assessment": "<1-sentence summary>"
  },
  "recommended_containment": {
    "auto_kill_process": <boolean>,
    "auto_isolate_host": <boolean>,
    "requires_human_approval": <boolean>,
    "actions": ["<action 1>", "<action 2>"]
  },
  "eradication_steps": [
    "<step 1>",
    "<step 2>"
  ]
}
```

---

## 6. Visual Integration Diagram (Mermaid.js)

```mermaid
flowchart TD
    subgraph Endpoint ["Windows 10 Endpoint"]
        W10["Wazuh Agent + Sysmon + FIM<br/>(Mass Edits, Ransom Note, Recovery Inhibit)"]
    end

    subgraph SIEM ["Ubuntu SIEM"]
        WM["Wazuh Manager<br/>Rules 100151-100155"]
    end

    subgraph SOAR ["Ubuntu SOAR (n8n)"]
        WH["Webhook -> Switch (PB-06)"]
        NORM["Normalize Fields & Hash/IP"]
        TI["VirusTotal & AbuseIPDB"]
        LLM["Ollama (llama3) on Win 11"]
        GATE{"Confirmed Impact?<br/>100152-100155 & Conf >= 85"}
    end

    subgraph Response ["Containment & Ticketing"]
        AR["Wazuh Active Response<br/>Auto Kill PID + Isolate Host"]
        HITL["Telegram HITL Approval<br/>(Rule 100151 / Low Conf)"]
        HIVE["TheHive Severity 4 Case<br/>+ SOC Emergency Alert"]
    end

    W10 --> WM --> WH --> NORM --> TI --> LLM --> GATE
    GATE -->|"Yes (Emergency)"| AR --> HIVE
    GATE -->|"No (Verify)"| HITL --> HIVE
```

---

## 7. Safe Simulation & Test Verification Plan

Validate `PB-06-RANSOM` safely without encrypting any data or altering system recovery settings:

1. **Test Case 1 — Safe Ransom Note File Trigger (Rule `100152`):**
   * **Action:** Create an empty, harmless text file in a monitored test folder on Windows 10 (e.g., `New-Item "$env:USERPROFILE\Documents\README_DECRYPT_SOC_TEST.txt" -ItemType File`).
   * **Expected Result:** Wazuh FIM/Sysmon fires Rule `100152` -> n8n routes to `PB-06` -> Ollama returns `CRITICAL` / `TRUE_POSITIVE` -> TheHive logs a Severity 4 Case and Active Response isolation trigger is verified (test in dry-run mode first so you don't cut your own lab RDP session).
2. **Test Case 2 — Safe Non-Admin Recovery Check (Rule `100153`/`100154`):**
   * **Action:** Run a read-only or non-privileged command that fails harmlessly due to lack of admin rights (so no backups or boot settings are modified) while generating a Sysmon process creation log for detection testing, or replay a synthetic JSON test payload directly to the n8n `/wazuh-soc-ingest` webhook via `curl`.
   * **Expected Result:** n8n normalizes the alert, Ollama outputs valid JSON adhering to the Section 5 schema, and TheHive/Telegram display the emergency containment workflow cleanly.
   * **Cleanup:** Delete `README_DECRYPT_SOC_TEST.txt` after verification.