# Playbook 9: File Integrity Monitoring (FIM) & Critical System Tampering (`PB-09-FIM`)

## 1. Playbook Metadata

* **Playbook ID:** `PB-09-FIM`
* **Playbook Name:** File Integrity Monitoring (FIM) & Critical System Tampering Response
* **Target Assets:** Windows 10 Endpoint (Wazuh Agent + Sysmon + FIM), Ubuntu Server (Wazuh Manager + FIM)
* **Severity Mapping:**
  * **Medium (Wazuh Level 7–10):** Built-in `syscheck` rules (`550` modified, `553` deleted, `554` added) on standard monitored paths; Rule `100168` (Windows `hosts` file modification)
  * **High / Critical (Wazuh Level 12–14):** Rules `100166` (Linux `/etc/passwd`, `/etc/shadow`, `/etc/sudoers` tampering), `100167` (`/etc/ssh/sshd_config` tampering), `100169` (Windows `System32` binary modification), `100170` (Unauthorized web root `/var/www/html` modification)
* **MITRE ATT&CK Mapping:**
  * **Tactics:** Persistence (`TA0003`), Defense Evasion (`TA0005`), Impact (`TA0040`)
* **Triggering Wazuh Rule IDs:** `550`, `553`, `554`, `100166`, `100167`, `100168`, `100169`, `100170`
* **Triggering Wazuh Rule Groups:** `syscheck`, `system_tampering`
* **SLA Targets:**
  * **MTTD:** < 1 minute (real-time Wazuh `syscheck` whodata/realtime monitoring)
  * **MTTA:** < 2 minutes (automated n8n hash enrichment + Ollama triage)
  * **MTTC:** < 10 minutes (Human-in-the-Loop host/service containment)
  * **MTTR:** < 4 hours (file restoration from known-good baseline and integrity verification)

---

## 2. NIST/SANS 6-Phase Execution Plan

### Phase 1 – Detection

1. **Wazuh Rule Triggers (`/var/ossec/etc/rules/local_rules.xml` & built-in `syscheck`):**
   * `550` / `553` / `554`: Core Wazuh FIM alerts for file modification, deletion, or addition.
   * `100166`: Unauthorized modification to `/etc/passwd`, `/etc/shadow`, or `/etc/sudoers`.
   * `100167`: Unauthorized change to `/etc/ssh/sshd_config` (e.g., enabling root login or password auth).
   * `100168`: Modification to Windows `C:\Windows\System32\drivers\etc\hosts`.
   * `100169`: Modification or replacement of binaries inside `C:\Windows\System32\`.
   * `100170`: Unauthorized file creation or modification inside `/var/www/html`.
2. **Webhook Trigger:** Forward alerts matching `<group>syscheck,system_tampering</group>` and `<level>10</level>` to `http://<Ubuntu_Server_IP>:5678/webhook/wazuh-soc-ingest`.
3. **Key JSON Fields Extracted in n8n:** `rule.id`, `rule.level`, `rule.description`, `agent.id`, `agent.name`, `syscheck.path`, `syscheck.event`, `syscheck.sha256_after`, `syscheck.sha256_before`, `syscheck.audit.user.name`, `syscheck.audit.process.name`, `syscheck.diff`.

### Phase 2 – Triage & Enrichment

1. **Hash & Diff Extraction:** Extract `syscheck.sha256_after`, the modified file path, the modifying user/process (`whodata`), and any recorded `syscheck.diff`.
2. **Threat Intelligence Enrichment:**
   * **VirusTotal:** Query `GET https://www.virustotal.com/api/v3/files/{{sha256_after}}` for modified binaries or web scripts (`100169`, `100170`).
   * **AbuseIPDB:** If `syscheck.diff` (e.g., in `hosts` or web files) contains an external IPv4 address, query `GET https://api.abuseipdb.com/api/v2/check?ipAddress={{ip}}&maxAgeInDays=90`.
3. **False Positive Filtering:**
   * Cross-check against active OS patch windows (`apt`/`unattended-upgrades` on Ubuntu, `TrustedInstaller`/`TiWorker` on Windows) and approved deployment pipelines for `/var/www/html`.
   * Flag unsigned or user-initiated edits to `/etc/shadow`, `/etc/sudoers`, `sshd_config`, or `System32` as high-confidence `TRUE_POSITIVE`.
4. **Local AI Triage (`Ollama / llama3`):** Submit normalized FIM metadata, `diff` snippet, and VT/AbuseIPDB results to `http://<Windows11_IP>:11434/api/chat` for offline risk classification.

### Phase 3 – Containment

* **Automated Containment (Scoped to External IOCs):**
  * **Trigger Condition:** External malicious IP extracted from `syscheck.diff` (e.g., rogue `hosts` redirect or web shell C2) with `Ollama.confidence >= 85`.
  * **Action:** Invoke Wazuh Active Response (`firewall-drop` / `netsh`) to block the external IP.
* **Human-in-the-Loop (HITL) Containment (Primary Control — Requires Analyst Approval):**
  * **Trigger Condition:** All critical system tampering alerts (`100166`–`100170`) where modifying system files or isolating the server could impact availability.
  * **Action:** Send an urgent Telegram/Email approval card displaying `syscheck.path`, `diff`, and modifying user/process with buttons: `Isolate Host` / `Stop Web/SSH Service` / `Authorized Change - Close`.
* **Escalation Rules:** Immediately escalate to **Tier 2 / IR Lead** on any confirmed unauthorized change to `/etc/shadow`, `/etc/sudoers`, `System32`, or `/var/www/html`.

### Phase 4 – Eradication

Execute on the affected host after HITL approval and forensic backup of the tampered file:

**Ubuntu Server (`sudo`):**
```bash
# 1. Preserve forensic copy of tampered file
sudo cp -p <TAMPERED_FILE_PATH> /root/ir_evidence/

# 2. Restore critical config from known-good backup and validate syntax
sudo cp /root/known_good_backups/sshd_config /etc/ssh/sshd_config
sudo sshd -t && sudo systemctl reload ssh

# 3. Validate sudoers integrity and remove unauthorized web root files
sudo visudo -c
sudo rm -f /var/www/html/<UNAUTHORIZED_FILE>
```

**Windows 10 (Admin PowerShell):**
```powershell
# 1. Preserve and restore Windows hosts file (Rule 100168)
Copy-Item "C:\Windows\System32\drivers\etc\hosts" "C:\Windows\Temp\ir_hosts_evidence.txt"
Set-Content -Path "C:\Windows\System32\drivers\etc\hosts" -Value "# Restored clean hosts file"

# 2. Verify and repair tampered System32 binaries (Rule 100169)
sfc /scannow
```

### Phase 5 – Recovery

1. **Baseline Restoration & Verification:** Confirm file hashes match known-good baselines (`sha256sum` / `Get-FileHash`), validate SSH/web service health, and rotate credentials if `/etc/shadow` or `sshd_config` was exposed.
2. **Host Un-isolation:** Remove isolation firewall rules once clean file integrity is verified.
3. **Clean State Verification in Wazuh:** Trigger a manual FIM scan or monitor Wazuh Discover for 30 minutes under `rule.groups:(syscheck OR system_tampering)` to confirm no unauthorized re-modifications occur.

### Phase 6 – Post-Incident

1. **Automated TheHive Case Creation:** n8n opens a TheHive Case (Severity 2 for `hosts`/minor FIM; Severity 3–4 for `100166`, `100167`, `100169`, `100170`) attaching `syscheck.path`, `sha256_after`, `diff`, and modifying process.
2. **AI-Assisted Incident Summary:** Trigger Ollama (`llama3`) to draft a concise change-impact summary for the ticket.
3. **Human Validation Checklist:**
   * [ ] Confirmed whether an approved patch or deployment ticket explained the file change.
   * [ ] Verified restored files match known-good hashes and permissions.
   * [ ] Validated AI summary against raw Wazuh `syscheck` logs.
4. **Detection Tuning:** Exclude benign high-churn cache/log subdirectories from `<syscheck>` in `ossec.conf` while keeping `realtime="yes" report_changes="yes"` on critical paths.

---

## 3. n8n Workflow Blueprint (Node-by-Node)

1. **`Webhook` (`Wazuh_Alert_Ingest`):** `POST /wazuh-soc-ingest` (Header Auth `X-Wazuh-Token`).
2. **`Switch` (`Route_PB09`):** Matches `{{ $json.body.rule.groups.includes('syscheck') || $json.body.rule.groups.includes('system_tampering') }}`.
3. **`Edit Fields` (`Normalize_PB09_Fields`):** Maps `rule_id`, `rule_level`, `agent_id`, `agent_name`, `file_path` (`syscheck.path`), `fim_event`, `sha256_after`, `actor_user`, `actor_process`, and `diff`.
4. **`Code` (`Check_Patch_Context_And_Extract_IP`):** Flags known OS updater processes (`TrustedInstaller`, `apt`, `dpkg`) and regex-extracts any external IP from `diff`.
5. **`IF` (`Has_Hash_Or_IP`):**
   * **True Branch (Parallel):** `HTTP Request` to VirusTotal (`/api/v3/files/{{sha256_after}}`) and AbuseIPDB (if external IP found in `diff`).
6. **`Merge` (`Combine_PB09_Context`):** Combines normalized FIM fields with TI results.
7. **`HTTP Request` (`Ollama_Llama3_FIM_Triage`):** `POST http://<Windows11_IP>:11434/api/chat` (`model: llama3`, `format: json`, `temperature: 0.1`) with Section 5 System Prompt.
8. **`Code` (`Parse_Ollama_JSON`):** Parses strict JSON output.
9. **`IF` (`External_IP_AutoBlock_Gate`):**
   * **True Branch:** Calls Wazuh Active Response to block malicious external IP found in `diff`, then routes to HITL.
   * **False Branch:** Sends Telegram HITL approval card (`Wait` node) for host isolation or service containment.
10. **`HTTP Request` (`Create_TheHive_Case_PB09`):** `POST http://<Ubuntu_IP>:9000/api/v1/case` (tags `["PB-09", "fim", "system_tampering"]`).
11. **`Telegram` (`SOC_Final_Notification`):** Sends Case ID, tampered file path, and containment status.

---

## 4. Automation Decision Matrix & Manual vs. Automated Table

| NIST Phase | Action | Execution Type | Tool Used | Justification |
| :--- | :--- | :--- | :--- | :--- |
| **Detection** | Capture real-time FIM changes on critical OS/web paths (`550`–`554`, `100166`–`100170`) | Fully Automated | Wazuh `syscheck` + n8n | Immediate visibility into unauthorized system tampering. |
| **Triage & Enrichment** | Enrich new file hashes/IPs and filter known OS patch processes | Fully Automated | n8n + VT/AbuseIPDB + Ollama (`llama3`) | Rapidly separates patching noise from malicious tampering offline. |
| **Containment** | Block malicious external IP discovered in modified `hosts` or web files | Fully Automated | Wazuh Active Response | Low-risk network block halts redirect or C2 communication. |
| **Containment** | Isolate host or stop SSH/web services on critical file tampering | Semi-Automated with Approval | n8n Telegram HITL + Wazuh AR | Prevents self-inflicted outages during legitimate admin changes. |
| **Eradication** | Preserve evidence, restore known-good configs/binaries, run `sfc` | Manual | PowerShell / Ubuntu CLI | File restoration requires human validation to avoid breaking services. |
| **Recovery** | Verify baseline hashes, rotate exposed credentials, confirm clean FIM scan | Manual | OS Admin / Wazuh Dashboard | Confirms system integrity before returning to full production. |
| **Post-Incident** | Create TheHive Case with hash/diff observables and AI summary | Fully Automated | n8n + TheHive + Ollama (`llama3`) | Standardizes change-audit documentation. |
| **Post-Incident** | Validate AI summary and tune `syscheck` ignore paths | Manual | SOC Analyst + `ossec.conf` | Ensures accurate audit trails and minimal FIM alert fatigue. |

---

## 5. Dedicated Ollama (`llama3`) System Prompt

```text
You are a Senior Tier-2 SOC Analyst specializing in File Integrity Monitoring (FIM) and Critical System Tampering (MITRE ATT&CK TA0003, TA0005, TA0040).

Analyze ONLY the provided Wazuh syscheck alert JSON, file diff, actor process/user, and VirusTotal/AbuseIPDB data. Do not invent hashes, file paths, or change tickets. Use "Unknown" for missing fields.

Evaluation Rules:
1. Unauthorized edits to /etc/passwd, /etc/shadow, /etc/sudoers (100166), sshd_config (100167), System32 binaries (100169), or /var/www/html (100170) outside known OS updater processes are HIGH/CRITICAL TRUE_POSITIVE; set requires_human_approval = true.
2. Windows hosts file edits (100168) redirecting to external IPs or blocking security domains are HIGH TRUE_POSITIVE.
3. Changes performed by verified OS patchers (TrustedInstaller, apt, dpkg) with clean VT hashes are FALSE_POSITIVE or LOW.

Respond ONLY with a single valid JSON object matching this schema:
{
  "verdict": "TRUE_POSITIVE | FALSE_POSITIVE | SUSPICIOUS",
  "confidence": <integer 0-100>,
  "severity": "LOW | MEDIUM | HIGH | CRITICAL",
  "ioc_summary": {
    "tampered_path": "<string or Unknown>",
    "sha256_after": "<string or Unknown>",
    "modifying_actor": "<user or process, or Unknown>",
    "threat_intel_assessment": "<1-sentence summary>"
  },
  "recommended_containment": {
    "auto_block_ip": <boolean>,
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
    subgraph Endpoints ["Monitored Hosts"]
        W10["Windows 10 FIM<br/>(hosts, System32)"]
        UBU["Ubuntu Server FIM<br/>(/etc/passwd, sshd_config, /var/www/html)"]
    end

    subgraph SIEM ["Ubuntu SIEM"]
        WM["Wazuh Manager<br/>Rules 550-554, 100166-100170"]
    end

    subgraph SOAR ["Ubuntu SOAR (n8n)"]
        WH["Webhook -> Switch (PB-09)"]
        NORM["Normalize Path, Hash, Diff, Actor"]
        TI["VirusTotal (Hash) & AbuseIPDB (Diff IP)"]
        LLM["Ollama (llama3) on Win 11"]
        GATE{"Malicious External IP in Diff?"}
    end

    subgraph Response ["Containment & Ticketing"]
        AR["Wazuh Active Response<br/>Block External IP"]
        HITL["Telegram HITL Approval<br/>(Isolate Host / Stop Service)"]
        HIVE["TheHive Case Creation<br/>Hash + Diff + AI Summary"]
    end

    W10 --> WM
    UBU --> WM
    WM --> WH --> NORM --> TI --> LLM --> GATE
    GATE -->|"Yes"| AR --> HITL
    GATE -->|"No"| HITL
    HITL --> HIVE
```

---

## 7. Safe Simulation & Test Verification Plan

Validate `PB-09-FIM` safely using non-destructive, reversible file edits:

1. **Test Case 1 — Safe Web Root FIM Addition (Rule `100170`):**
   * **Action (Ubuntu Server):** Create and remove a harmless empty text file in `/var/www/html`:
```bash
sudo touch /var/www/html/soc_fim_test.txt
sudo rm -f /var/www/html/soc_fim_test.txt
```
   * **Expected Result:** Wazuh FIM fires `554`/`100170` -> n8n extracts `file_path` and `sha256_after` -> Ollama returns `HIGH`/`CRITICAL` with `requires_human_approval: true` -> Telegram sends HITL prompt and TheHive creates a tracking Case.
2. **Test Case 2 — Safe Windows `hosts` Comment Append (Rule `100168`):**
   * **Action (Windows 10 Admin PowerShell):** Append a harmless comment line (`# SOC FIM Test`) to `C:\Windows\System32\drivers\etc\hosts`, verify the Wazuh FIM alert and `syscheck.diff` in n8n/TheHive, then remove the comment line.
   * **Expected Result:** Wazuh fires `550`/`100168`, Ollama evaluates the diff cleanly without hallucinating malicious IPs, and TheHive logs the file integrity change.