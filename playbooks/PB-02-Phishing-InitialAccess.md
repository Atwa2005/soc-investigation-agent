# Playbook 2: Phishing & Initial Access (`PB-02-PHISH`)

## 1. Playbook Metadata

* **Playbook ID:** `PB-02-PHISH`
* **Playbook Name:** Phishing Delivery, Malicious Document Execution & Initial Access Response
* **Target Assets:** Windows 10 Endpoint (Wazuh Agent + Sysmon), Email/Browser User Workstations
* **Severity Mapping:**
  * **Low / Medium (Wazuh Level 9–10):** Rules `100115` (ISO/IMG/VHD Container Drop), `100118` (Browser/Office Script Drop), `100120` (High-Risk Mark-of-the-Web Download)
  * **High (Wazuh Level 11):** Rules `100113` (Office Macro / Child Utility), `100116` (Explorer Malicious LNK Script Execution), `100117` (Browser Spawning Shell/Interpreter), `100119` (WSH Executing Script in Temp/AppData/Public)
  * **Critical (Wazuh Level 12):** Rules `100111` (Office Spawning Command Shell), `100112` (Office Spawning LOLBin), `100114` (Suspicious `mshta.exe` HTA/URL Execution)
* **MITRE ATT&CK Mapping:**
  * **Tactics:** Initial Access (`TA0001`), Execution (`TA0002`), Defense Evasion (`TA0005`)
  * **Techniques:** Phishing (`T1566` — Spearphishing Attachment `T1566.001`, Spearphishing Link `T1566.002`), User Execution (`T1204` — Malicious Link `T1204.001`, Malicious File `T1204.002`), System Binary Proxy Execution (`T1218` — Mshta `T1218.005`), Command and Scripting Interpreter (`T1059` — Visual Basic `T1059.005`, JavaScript `T1059.007`)
* **Triggering Wazuh Rule IDs:** `100111`, `100112`, `100113`, `100114`, `100115`, `100116`, `100117`, `100118`, `100119`, `100120`
* **Triggering Wazuh Rule Groups:** `phishing`, `initial_access` (Sub-groups: `office_shell`, `office_lolbin`, `macro_execution`, `hta_execution`, `iso_delivery`, `lnk_execution`, `browser_spawn`, `suspicious_download`, `script_execution`, `motw_download`)
* **SLA Targets:**
  * **MTTD (Mean Time to Detect):** < 1 minute (real-time Sysmon Event IDs 1, 11, and 15 ingestion)
  * **MTTA (Mean Time to Acknowledge / Automated Triage):** < 2 minutes (automated IOC regex extraction, VT/AbuseIPDB lookup, and Ollama triage)
  * **MTTC (Mean Time to Contain):** < 3 minutes for malicious payload process kill & outbound C2/staging IP block (Automated for Level 12 confirmed threats); < 10 minutes for full endpoint network isolation (Human-in-the-Loop)
  * **MTTR (Mean Time to Recover):** < 2 hours for artifact removal, credential precaution, and clean host verification

---

## 2. NIST/SANS 6-Phase Execution Plan

### Phase 1 – Detection

1. **Wazuh Rule Triggers:** Alerts fire in `/var/ossec/etc/rules/local_rules.xml` under the parent group `local,soc_capstone,phishing,initial_access,` across three Sysmon telemetry channels:
   * **Sysmon Event ID 1 (Process Creation):**
     * `100111`: Office (`winword`, `excel`, `powerpnt`, `outlook`, `onenote`) spawning `cmd.exe`, `powershell.exe`, or `pwsh.exe`.
     * `100112`: Office (`winword`, `excel`, `powerpnt`, `outlook`, `msaccess`) spawning LOLBins (`mshta`, `wscript`, `cscript`, `rundll32`, `regsvr32`, `certutil`, `bitsadmin`).
     * `100113`: Office / `eqnedt32.exe` spawning `wmic`, `msdt`, `msiexec`, or `schtasks`.
     * `100114`: `mshta.exe` executing an `http(s)://` URL, `.hta` file, or payload inside `\Temp\`, `\AppData\`, or `\Downloads\`.
     * `100116`: `explorer.exe` launching a script interpreter with `-w hidden`, `-windowstyle hidden`, `-enc`, `http(s):`, or `.lnk`.
     * `100117`: Web browsers (`chrome`, `msedge`, `firefox`, `brave`, `opera`) spawning a shell or script interpreter.
     * `100119`: `wscript.exe` / `cscript.exe` executing `.vbs`, `.vbe`, `.js`, `.jse`, or `.wsf` from `\Temp\`, `\AppData\`, `\Downloads\`, or `\Public\`.
   * **Sysmon Event ID 11 (FileCreate):**
     * `100115`: Creation of `.iso`, `.img`, `.vhd`, or `.vhdx` container images in `\Downloads\`, `\Temp\`, or `\AppData\`.
     * `100118`: Browser or Office dropping `.vbs`, `.vbe`, `.js`, `.jse`, `.hta`, `.ps1`, `.bat`, `.cmd`, or `.scr` in user directories.
   * **Sysmon Event ID 15 (FileCreateStreamHash — Mark-of-the-Web):**
     * `100120`: NTFS Alternate Data Stream `:Zone.Identifier` created on high-risk downloaded files (`.iso`, `.img`, `.hta`, `.lnk`, `.vbs`, `.js`, `.ps1`).
2. **Wazuh-to-n8n Webhook Trigger:** Forward alerts matching `<group>phishing,initial_access</group>` and `<level>9</level>` from `/var/ossec/etc/ossec.conf` to `http://<Ubuntu_Server_IP>:5678/webhook/wazuh-soc-ingest`.
3. **Mandatory JSON Fields Extracted in n8n:**
   * **Alert Metadata:** `id`, `timestamp`, `rule.id`, `rule.level`, `rule.description`, `rule.groups`, `rule.mitre.id`, `agent.id`, `agent.name`, `agent.ip`.
   * **Process & Delivery Fields:** `data.win.eventdata.parentImage`, `data.win.eventdata.parentCommandLine`, `data.win.eventdata.image`, `data.win.eventdata.commandLine`, `data.win.eventdata.processId`, `data.win.eventdata.parentProcessId`, `data.win.eventdata.user`, `data.win.eventdata.hashes`.
   * **File & MOTW Fields:** `data.win.eventdata.targetFilename`, `data.win.eventdata.contents` (contains `HostUrl=` and `ReferrerUrl=` inside `:Zone.Identifier` for Rule `100120`).

### Phase 2 – Triage & Enrichment

1. **Automated IOC Extraction (Regex Parsing in n8n):**
   * Parse `commandLine`, `parentCommandLine`, and `contents` (from Rule `100120` Zone.Identifier) to extract:
     * **URLs:** `https?://[^\s"'<>]+`
     * **Domains & IPv4s:** Extracted from parsed URLs or raw command lines.
     * **SHA256 Hash:** Extracted from Sysmon `hashes` field (`SHA256=([A-Fa-f0-9]{64})`).
2. **Threat Intelligence Enrichment:**
   * **VirusTotal (URL / Domain / File Hash):**
     * If a URL is extracted: Base64url-encode the URL (strip `=`) and query `GET https://www.virustotal.com/api/v3/urls/{{url_id}}`.
     * If a Domain is extracted: Query `GET https://www.virustotal.com/api/v3/domains/{{domain}}`.
     * If a File SHA256 is extracted (Sysmon Event 1/15): Query `GET https://www.virustotal.com/api/v3/files/{{sha256}}`.
   * **AbuseIPDB (Staging Server IP):**
     * If an external IPv4 address is embedded directly in `commandLine` or `HostUrl`, query `GET https://api.abuseipdb.com/api/v2/check?ipAddress={{extracted_ip}}&maxAgeInDays=90`.
3. **False Positive Filtering Criteria:**
   * **Rules `100115`, `100118`, `100120` (Downloads/MOTW Only):** Downloading an `.iso` (e.g., Ubuntu ISO from `releases.ubuntu.com`) or `.ps1` from an approved corporate/developer domain (`github.com`, `microsoft.com`) without subsequent execution (`100111`–`100114`, `100116`–`100119`) is logged as **Informational / Low Priority** rather than triggering immediate containment.
   * **Rule `100113` (`msiexec` / `schtasks`):** Verify if triggered by legitimate Office Click-to-Run or signed enterprise add-in installers (`OfficeClickToRun.exe`).
   * **Rule `100117` (Browser Spawning Shell):** Check if the user is a developer launching a local IDE protocol handler; unsigned script execution or hidden flags (`-w hidden`, `-enc`) are never benign.
4. **Local AI Triage (`Ollama / llama3`):** Submit the process tree (`parentImage` -> `image` + `commandLine`), dropped `targetFilename`, extracted URLs/MOTW `HostUrl`, and VirusTotal/AbuseIPDB results to `http://<Windows11_IP>:11434/api/chat` using the dedicated system prompt in Section 5.

### Phase 3 – Containment

Containment differentiates between **active malicious execution** (immediate disruption) and **file download / staging** (quarantine & verification):

* **Automated Containment (Zero-Touch Execution):**
  * **Trigger Condition:** Rules `100111`, `100112`, `100114`, `100116`, `100117`, or `100119` AND `Ollama.verdict == "TRUE_POSITIVE"` AND (`Ollama.confidence >= 85` OR `VirusTotal.malicious >= 2`).
  * **Action 1 (Block Staging/Payload Server IP):** If an external IP was extracted from the command line or MOTW `HostUrl`, n8n calls Wazuh Active Response (`netsh` on Windows 10) to block outbound connections to that IP.
  * **Action 2 (Kill Active Malicious Child Process):** n8n invokes a custom Wazuh Active Response script (`win-kill-proc.cmd`) on the Windows 10 agent passing `processId` (`data.win.eventdata.processId`) to terminate the spawned shell/LOLBin (`cmd`, `powershell`, `mshta`, `wscript`) before second-stage payload download completes.
* **Human-in-the-Loop (HITL) Containment (Requires Analyst Approval):**
  * **Trigger Condition:**
    * Any Level 12 execution alert (`100111`, `100112`, `100114`) where **Full Endpoint Network Isolation** is recommended (e.g., process already exited before kill or outbound connection succeeded).
    * Rules `100113`, `100115`, `100118`, `100120` where VirusTotal returns `malicious >= 1` or `Ollama.verdict == "SUSPICIOUS"`.
  * **Action:** n8n sends a Telegram/Email HITL card with the full `parentImage -> image -> commandLine` chain, MOTW `HostUrl`, and two approval buttons (`Isolate Host & Quarantine File` / `False Positive - Close`).
  * **Approved Actions:**
    * Isolate Windows 10 endpoint via Wazuh Active Response (`win-isolate-host.ps1`, allowing only Wazuh Manager TCP 1514/1515).
    * Quarantine dropped payload file (`targetFilename`) and notify mail/proxy admins to purge the phishing email/URL across all mailboxes.
* **Escalation Rules:**
  * Immediately escalate to **Tier 2 / IR Lead** if a Phishing/Initial Access alert (`100111`–`100120`) is followed within 5 minutes on the same `agent.id` by a **Playbook 3** (`malware`, `persistence`, `defense_evasion`) or **Playbook 4** (`c2`, `exfiltration`) alert.

### Phase 4 – Eradication

Execute the following commands on the Windows 10 endpoint (Run as Administrator in PowerShell) after containment:

```powershell
# 1. Kill any remaining malicious child or parent processes (Rules 100111-100114, 100116-100119)
Stop-Process -Id <CHILD_PID> -Force -ErrorAction SilentlyContinue
Get-Process -Name mshta, wscript, cscript -ErrorAction SilentlyContinue | Stop-Process -Force

# 2. Dismount any mounted malicious ISO/IMG/VHD container images (Rule 100115)
Get-Volume | Where-Object { $_.DriveType -eq 'CD-ROM' } | ForEach-Object {
    Get-DiskImage -DevicePath "\\.\$($_.DriveLetter):" -ErrorAction SilentlyContinue | Dismount-DiskImage
}

# 3. Inspect Zone.Identifier (MOTW) for forensic evidence before deleting dropped payload (Rules 100115, 100118, 100120)
Get-Content -Path "<TARGET_FILENAME>" -Stream Zone.Identifier -ErrorAction SilentlyContinue | Out-File C:\Windows\Temp\ir_motw_evidence.txt

# 4. Quarantine (move & strip permissions) or securely delete the malicious payload, LNK, HTA, or Office doc
Remove-Item -Path "<TARGET_FILENAME>" -Force

# 5. Clear Office temporary cache and browser download staging folders for the affected user
Remove-Item -Path "C:\Users\<USERNAME>\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\*" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -Path "C:\Users\<USERNAME>\AppData\Local\Temp\*.hta", "C:\Users\<USERNAME>\AppData\Local\Temp\*.vbs", "C:\Users\<USERNAME>\AppData\Local\Temp\*.js" -Force -ErrorAction SilentlyContinue

# 6. Trigger an immediate Windows Defender quick scan on user directories
Start-MpScan -ScanType CustomScan -ScanPath "C:\Users\<USERNAME>"
```

### Phase 5 – Recovery

1. **Credential & Session Precaution:**
   * If the phishing payload executed (`100111`–`100114`, `100116`, `100117`, `100119`), revoke active browser session tokens/cookies for the affected user and force a password reset as a precaution against infostealers.
2. **Endpoint Hardening (Prevent Recurrence):**
   * Verify Microsoft Office Trust Center blocks macros from the internet (`BlockContentExecutionFromInternet = 1`).
   * Verify Attack Surface Reduction (ASR) rules (e.g., *Block all Office applications from creating child processes*) or file association hardening (disassociating `.vbs`, `.js`, `.hta` from `wscript.exe`/`mshta.exe` to `notepad.exe`).
3. **Host Un-isolation & Clean State Verification in Wazuh:**
   * Remove network isolation rules once eradication and Defender scan return clean.
   * Monitor Wazuh Discover for 30 minutes filtering by `agent.name:<WIN10_HOST>` and `rule.groups:(phishing OR initial_access OR persistence OR c2)` to verify no lingering scheduled tasks, Run keys, or outbound beacons fire.

### Phase 6 – Post-Incident

1. **Automated TheHive Case Creation:** n8n creates a TheHive Case (Severity 2 for downloads/MOTW `100115`/`100118`/`100120`; Severity 3–4 for active execution `100111`–`100114`, `100116`, `100117`, `100119`) with Observables (`url`, `domain`, `ip`, `hash`, `filename`) and full process lineage.
2. **AI-Assisted Incident Timeline & User Awareness Summary:** Trigger Ollama (`llama3`) to generate both the technical incident report and a non-technical coaching note for the targeted user explaining the phishing lure.
3. **Mandatory Human Validation Checklist (Before Closing Ticket):**
   * [ ] Confirmed extracted URLs/domains/hashes in the AI summary match raw Sysmon Event 1/11/15 fields.
   * [ ] Verified whether any other endpoints downloaded the same file hash or contacted the same staging URL.
   * [ ] Confirmed mounted `.iso`/`.img` drives were dismounted and dropped payloads deleted.
   * [ ] Confirmed no follow-on persistence (`100126`/`100127`) or C2 traffic (`100136`/`100137`) occurred post-execution.
4. **Detection Tuning & Lessons Learned:**
   * Block confirmed malicious phishing domains/URLs on DNS sinkhole / web proxy / email gateway.
   * Whitelist verified corporate software deployment tools or signed Office add-ins in `local_rules.xml` if false positives occurred on `100113` or `100118`.

---

## 3. n8n Workflow Blueprint (Node-by-Node)

1. **Node 1: `Webhook` (`Wazuh_Alert_Ingest`)**
   * **Method:** `POST` | **Path:** `/wazuh-soc-ingest` | **Authentication:** Header Auth (`X-Wazuh-Token`).
2. **Node 2: `Switch` (`Route_By_Playbook_Group`)**
   * **Output 1 (`PB-02-PHISH`):** `{{ $json.body.rule.groups.includes('phishing') || $json.body.rule.groups.includes('initial_access') }}`
3. **Node 3: `Edit Fields (Set)` (`Normalize_PB02_Fields`)**
   * `rule_id`: `{{ $json.body.rule.id }}`
   * `rule_level`: `{{ $json.body.rule.level }}`
   * `rule_desc`: `{{ $json.body.rule.description }}`
   * `agent_id`: `{{ $json.body.agent.id }}`
   * `agent_name`: `{{ $json.body.agent.name }}`
   * `parent_image`: `{{ $json.body.data?.win?.eventdata?.parentImage || 'N/A' }}`
   * `image`: `{{ $json.body.data?.win?.eventdata?.image || 'N/A' }}`
   * `command_line`: `{{ $json.body.data?.win?.eventdata?.commandLine || 'N/A' }}`
   * `process_id`: `{{ $json.body.data?.win?.eventdata?.processId || 'N/A' }}`
   * `target_filename`: `{{ $json.body.data?.win?.eventdata?.targetFilename || 'N/A' }}`
   * `motw_contents`: `{{ $json.body.data?.win?.eventdata?.contents || 'N/A' }}`
   * `hashes`: `{{ $json.body.data?.win?.eventdata?.hashes || 'N/A' }}`
   * `user`: `{{ $json.body.data?.win?.eventdata?.user || 'N/A' }}`
4. **Node 4: `Code` (`Extract_IOCs_From_Telemetry`)**
   * JavaScript regex parser scanning `command_line`, `motw_contents`, and `hashes` to output:
     * `extracted_url` (first match of `/https?:\/\/[^\s"'<>]+/i`)
     * `extracted_domain` (hostname parsed from `extracted_url`)
     * `extracted_ip` (external IPv4 if present)
     * `sha256` (match of `/SHA256=([A-Fa-f0-9]{64})/i`)
     * `vt_url_id` (base64url-encoded `extracted_url` without `=`)
5. **Node 5: `IF` (`Has_Enrichable_IOC`)**
   * **Condition:** `{{ $json.extracted_url !== 'N/A' || $json.sha256 !== 'N/A' || $json.extracted_ip !== 'N/A' }}`
   * **True Branch (Parallel Enrichment):**
     * **Node 6a: `HTTP Request` (`VT_URL_Or_Domain_Lookup`)** -> `GET https://www.virustotal.com/api/v3/urls/{{ $json.vt_url_id }}` (Headers: `x-apikey: <VT_API_KEY>`, `continueOnFail: true`).
     * **Node 6b: `HTTP Request` (`VT_File_Hash_Lookup`)** -> `GET https://www.virustotal.com/api/v3/files/{{ $json.sha256 }}` (`continueOnFail: true`).
     * **Node 6c: `HTTP Request` (`AbuseIPDB_Lookup`)** -> `GET https://api.abuseipdb.com/api/v2/check?ipAddress={{ $json.extracted_ip }}&maxAgeInDays=90` (`continueOnFail: true`).
   * **False Branch:** Proceeds directly to **Node 7**.
6. **Node 7: `Merge` (`Combine_PB02_Context`)**
   * Merges `Extract_IOCs_From_Telemetry` with all available VT/AbuseIPDB responses.
7. **Node 8: `HTTP Request` (`Ollama_Llama3_Phish_Triage`)**
   * **Method:** `POST` | **URL:** `http://<Windows11_IP>:11434/api/chat`
   * **Body:** `"model": "llama3"`, `"format": "json"`, `"stream": false`, `"options": { "temperature": 0.1 }`, with Section 5 System Prompt and merged alert/TI payload.
8. **Node 9: `Code` (`Parse_Ollama_PB02_JSON`)**
   * Safely parses `JSON.parse($input.first().json.message.content)` and extracts `verdict`, `confidence`, `severity`, `recommended_containment`.
9. **Node 10: `IF` (`Auto_Kill_And_Block_Gate`)**
   * **Condition (AND):**
     * `{{ ['100111','100112','100114','100116','100117','100119'].includes($('Normalize_PB02_Fields').item.json.rule_id) }}`
     * `{{ $json.verdict === 'TRUE_POSITIVE' && $json.confidence >= 85 }}`
   * **True Branch -> Node 11a (`HTTP Request`: `Wazuh_AR_Kill_Process`) & Node 11b (`HTTP Request`: `Wazuh_AR_Block_Staging_IP` if external IP exists):**
     * `PUT https://<Ubuntu_IP>:55000/active-response?agents_list={{ $('Normalize_PB02_Fields').item.json.agent_id }}`
     * Body: `{"command": "win-kill-proc", "arguments": ["{{ $('Normalize_PB02_Fields').item.json.process_id }}"]}`
     * Proceeds immediately to **Node 11c (`HITL_Host_Isolation_Approval`)** via Telegram to ask analyst if full host isolation is required.
   * **False Branch -> Node 11d (`Telegram` / `Email`: `HITL_Triage_Review`):**
     * For download/MOTW alerts (`100115`, `100118`, `100120`) or `SUSPICIOUS` verdicts, sends analyst review prompt without interrupting the user's workstation.
10. **Node 12: `HTTP Request` (`Create_TheHive_Case_PB02`)**
    * **Method:** `POST` | **URL:** `http://<Ubuntu_IP>:9000/api/v1/case`
    * Logs Case `[PB-02] {{ rule_id }} - {{ rule_desc }}`, attaches process tree, `target_filename`, `extracted_url`, `sha256`, and Ollama eradication steps.
11. **Node 13: `Telegram` (`SOC_Final_Notification`)**
    * Posts final summary, TheHive Case ID, and automated/pending containment actions.

---

## 4. Automation Decision Matrix & Manual vs. Automated Table

| NIST Phase | Action | Execution Type | Tool Used | Justification |
| :--- | :--- | :--- | :--- | :--- |
| **Detection** | Capture Sysmon Event 1, 11, and 15 phishing/initial access telemetry (`100111`–`100120`) | Fully Automated | Wazuh Agent + Sysmon + n8n Webhook | Phishing payloads execute in seconds; automated real-time ingestion is essential to catch transient LOLBin chains. |
| **Triage & Enrichment** | Regex-extract URLs, domains, IPs, and SHA256 hashes; query VirusTotal & AbuseIPDB | Fully Automated | n8n Code Node + VT / AbuseIPDB APIs | Eliminates manual copy-pasting of obfuscated command lines and Zone.Identifier streams. |
| **Triage & Enrichment** | Analyze parent-child process anomalies and assign verdict/confidence | Fully Automated | Local Ollama (`llama3`) | Evaluates complex Office/Browser-to-LOLBin command lines locally without leaking internal file paths or usernames to cloud LLMs. |
| **Containment** | Kill active malicious child process (`100111`, `100112`, `100114`, `100116`, `100117`, `100119`) & block external staging IP | Fully Automated | Wazuh Active Response (`win-kill-proc` / `netsh`) | High-confidence active execution requires sub-minute interruption to prevent stage-2 malware download or ransomware deployment. |
| **Containment** | Isolate Windows 10 endpoint from the network | Semi-Automated with Approval | n8n Wait/Telegram + Wazuh Active Response | Full host isolation disrupts user productivity; analyst must confirm active compromise before severing network access. |
| **Containment** | Quarantine downloaded files (`100115`, `100118`, `100120`) with no execution yet | Semi-Automated with Approval | n8n Approval + Endpoint Script / Defender | Users legitimately download `.iso` or `.ps1` files; automated deletion risks destroying legitimate work files. |
| **Eradication** | Dismount ISO/VHD drives, collect MOTW evidence, delete payloads, run Defender scan | Manual | PowerShell (Admin) + Windows Defender | Preserving `:Zone.Identifier` forensic artifacts before deletion and validating complete cleanup requires human oversight. |
| **Recovery** | Revoke browser sessions, rotate user password, verify Office macro/ASR hardening, un-isolate host | Manual | Windows Admin / Identity Provider / Wazuh | Identity recovery and restoring network access require confirmation that no persistence was established. |
| **Post-Incident** | Create TheHive Case with observables and draft technical timeline + user coaching note | Fully Automated | n8n + TheHive API + Ollama (`llama3`) | Standardizes phishing incident documentation and speeds up user awareness follow-up. |
| **Post-Incident** | Block phishing domain/sender at email/DNS layer, validate AI report, tune rules | Manual | SOC Analyst + Mail/DNS Gateway + TheHive | Perimeter blocks and rule exclusions require human validation to avoid blocking legitimate business partners. |

---

## 5. Dedicated Ollama (`llama3`) System Prompt

Paste this directly into the `system` role message of your n8n Ollama HTTP Request node (with `"format": "json"` and `"temperature": 0.1`):

```text
You are a Senior Tier-2 SOC Analyst specializing in Phishing Delivery, Malicious Office Macros, LOLBin Execution, and Initial Access triage (MITRE ATT&CK T1566, T1204, T1218, T1059).

Analyze ONLY the provided Wazuh alert JSON, Sysmon process/file telemetry, and VirusTotal/AbuseIPDB enrichment data. Do NOT fabricate URLs, file hashes, process names, or attack details that are not explicitly present in the input. Use "Unknown" for missing fields.

Evaluation Rules:
1. Rules 100111 (Office -> Shell), 100112 (Office -> LOLBin), and 100114 (mshta.exe with URL/HTA/Temp) are HIGH/CRITICAL TRUE_POSITIVE unless clearly proven benign by signed enterprise installer context.
2. Rules 100116 (Explorer -> hidden/encoded/LNK script), 100117 (Browser -> Shell), and 100119 (WSH running script from Temp/AppData/Public) are HIGH TRUE_POSITIVE when obfuscation, hidden windows, or remote URLs are present.
3. Rules 100115 (ISO/IMG drop), 100118 (Script drop), and 100120 (MOTW Zone.Identifier) represent delivery/staging rather than confirmed execution; rate as SUSPICIOUS (MEDIUM) unless VirusTotal flags the hash/URL as malicious, in which case escalate to HIGH TRUE_POSITIVE.
4. Recommend auto_kill_process = true ONLY for active execution rules (100111, 100112, 100114, 100116, 100117, 100119) with confidence >= 85. Always set requires_human_approval = true for full host isolation.

You MUST respond with a single valid JSON object matching this exact schema and nothing else (no markdown fences, no commentary):
{
  "verdict": "TRUE_POSITIVE | FALSE_POSITIVE | SUSPICIOUS",
  "confidence": <integer 0-100>,
  "severity": "LOW | MEDIUM | HIGH | CRITICAL",
  "ioc_summary": {
    "parent_process": "<string or Unknown>",
    "child_process": "<string or Unknown>",
    "target_file": "<string or Unknown>",
    "extracted_url_or_ip": "<string or Unknown>",
    "file_sha256": "<string or Unknown>",
    "threat_intel_assessment": "<concise 1-sentence summary of VT/AbuseIPDB findings>"
  },
  "recommended_containment": {
    "auto_kill_process": <boolean>,
    "auto_block_ip": <boolean>,
    "requires_human_approval": <boolean>,
    "actions": ["<action 1>", "<action 2>"]
  },
  "eradication_steps": [
    "<specific step 1>",
    "<specific step 2>"
  ]
}
```

---

## 6. Visual Integration Diagram (Mermaid.js)

```mermaid
flowchart TD
    subgraph Endpoint ["Windows 10 Victim Endpoint"]
        SYS["Sysmon Events 1, 11, 15<br/>(Office/Browser Spawn, Drops, MOTW)"]
        WA["Wazuh Agent"]
        SYS --> WA
    end

    subgraph SIEM ["SIEM Layer (Ubuntu Server)"]
        WM["Wazuh Manager<br/>Rules 100111-100120<br/>(phishing, initial_access)"]
    end

    subgraph SOAR ["SOAR Layer (n8n on Ubuntu)"]
        WH["Webhook Trigger<br/>/wazuh-soc-ingest"]
        SW["Switch Node<br/>Group: phishing / initial_access"]
        NORM["Edit Fields + Code Node<br/>Extract URL, Domain, IP, SHA256"]
        IOC{"IOC Found?"}
        TI["HTTP Request (Parallel)<br/>VirusTotal (URL/Hash) & AbuseIPDB"]
        LLM["HTTP Request<br/>Ollama (llama3) on Win 11<br/>http://Win11_IP:11434"]
        GATE{"Active Exec Gate?<br/>Rules 100111-12,14,16-17,19<br/>TRUE_POSITIVE + Conf >= 85"}
    end

    subgraph Response ["Containment & Case Management"]
        AR["Wazuh Active Response<br/>Kill Child PID + Block Staging IP"]
        HITL["Telegram / Email Approval<br/>Human-in-the-Loop<br/>(Isolate Host / Quarantine File)"]
        HIVE["TheHive Case Creation<br/>Process Tree + IOCs + AI Report"]
    end

    WA -->|"Sysmon JSON Logs"| WM
    WM -->|"JSON Alert Webhook"| WH
    WH --> SW --> NORM --> IOC
    IOC -->|"Yes"| TI --> LLM
    IOC -->|"No"| LLM
    LLM --> GATE
    GATE -->|"Yes (Auto-Disrupt)"| AR --> HITL
    GATE -->|"No (Triage/Review)"| HITL
    HITL --> HIVE
```

---

## 7. Safe Simulation & Test Verification Plan

Execute these non-destructive tests on the Windows 10 Victim endpoint to validate Playbook 2 end-to-end without introducing real malware:

### Test Case 1: Suspicious HTA Execution via `mshta.exe` (Triggers Rule `100114` — Critical Auto-Disrupt Path)
* **Safe Test Command (Run in PowerShell on Windows 10 — creates a benign local `.hta` file in `Temp` that simply opens a harmless text window and closes):**
  ```powershell
  Set-Content -Path "$env:TEMP\soc_capstone_test.hta" -Value "<script>window.close()</script>"
  mshta.exe "$env:TEMP\soc_capstone_test.hta"
  ```
* **Expected Verification:**
  * **Wazuh:** Sysmon Event 1 captures `mshta.exe` executing a `.hta` in `\Temp\`, triggering Rule `100114` (`level 12`, `phishing,initial_access,hta_execution`).
  * **n8n:** Routes to `PB-02-PHISH` -> extracts `image`, `command_line`, and `process_id` -> calls Ollama (`llama3`).
  * **Ollama (`llama3`):** Returns `"verdict": "TRUE_POSITIVE"`, `"severity": "CRITICAL"`, `"auto_kill_process": true`, `"requires_human_approval": true`.
  * **Containment & TheHive:** Active Response logs execution for `win-kill-proc`; Telegram prompts analyst for host isolation approval; TheHive creates a Severity 4 Case referencing `soc_capstone_test.hta`.

### Test Case 2: Windows Script Host Executing Script from `Temp` (Triggers Rule `100119`)
* **Safe Test Command (Run in PowerShell on Windows 10 — creates and runs a harmless 1-line `.vbs` echo script in `Temp`):**
  ```powershell
  Set-Content -Path "$env:TEMP\soc_test_script.vbs" -Value 'WScript.Echo "SOC Capstone Safe Test"'
  cscript.exe //nologo "$env:TEMP\soc_test_script.vbs"
  ```
* **Expected Verification:**
  * **Wazuh:** Sysmon Event 1 matches `cscript.exe` + `\Temp\...\soc_test_script.vbs`, triggering Rule `100119` (`level 11`, `script_execution`).
  * **n8n & Ollama:** Extracts `commandLine` and `user`; Ollama classifies as `HIGH` / `TRUE_POSITIVE` and recommends deleting `$env:TEMP\soc_test_script.vbs`.
  * **TheHive:** Case created with `soc_test_script.vbs` observable attached.

### Test Case 3: Container Image Drop & Mark-of-the-Web Simulation (Triggers Rules `100115` & `100120` — HITL Review Path)
* **Safe Test Command (Run in PowerShell on Windows 10 — creates an empty dummy `.iso` in `Downloads` and manually writes a harmless `:Zone.Identifier` ADS simulating an internet download):**
  ```powershell
  $testIso = "$env:USERPROFILE\Downloads\soc_capstone_invoice_test.iso"
  New-Item -Path $testIso -ItemType File -Force
  Set-Content -Path $testIso -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3`r`nHostUrl=[http://example.com/invoice.iso](http://example.com/invoice.iso)"
  ```
* **Expected Verification:**
  * **Wazuh:** Sysmon Event 11 triggers Rule `100115` (`level 10`, `iso_delivery`) and Sysmon Event 15 triggers Rule `100120` (`level 9`, `motw_download`).
  * **n8n:** Regex Code node extracts `http://example.com/invoice.iso` from `motw_contents` and queries VirusTotal.
  * **Ollama (`llama3`):** Classifies as `SUSPICIOUS` (`MEDIUM`) since no execution occurred, sets `"auto_kill_process": false`, and routes to the HITL review queue instead of disrupting the user.
  * **Cleanup after testing:**
```powershell
Remove-Item "$env:TEMP\soc_capstone_test.hta", "$env:TEMP\soc_test_script.vbs", "$env:USERPROFILE\Downloads\soc_capstone_invoice_test.iso" -Force -ErrorAction SilentlyContinue
```