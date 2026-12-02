# Playbook 10: Network Reconnaissance & Active Directory/Host Discovery (`PB-10-RECON`)

## 1. Playbook Metadata

* **Playbook ID:** `PB-10-RECON`
* **Playbook Name:** Network Reconnaissance, Active Directory Enumeration & Host Discovery Response
* **Target Assets:** Windows 10 Endpoint (Wazuh Agent + Sysmon Events 1 & 3), Ubuntu Server (Apache/Nginx Access Logs, Wazuh Manager)
* **Severity Mapping:**
  * **Medium (Wazuh Level 8–10):** Rules `100171` (Internal/External Network Port Scan), `100173` (Host & Domain Discovery Command Burst — `whoami /all`, `ipconfig`, `arp -a`, `net group`, `nltest`), `100174` (Web Directory / Endpoint Brute-Forcing — `gobuster`, `ffuf`, `dirb`)
  * **High / Critical (Wazuh Level 12–13):** Rules `100172` (BloodHound / SharpHound AD Enumeration Execution), `100175` (Correlated Multi-Vector Reconnaissance Burst)
* **MITRE ATT&CK Mapping:**
  * **Tactics:** Reconnaissance (`TA0043`), Discovery (`TA0007`)
  * **Techniques:** Active Scanning (`T1595` — Scanning IP Blocks `T1595.001`, Wordlist Scanning `T1595.003`), Network Service Discovery (`T1046`), Account Discovery (`T1087`), Domain Trust Discovery (`T1482`), System Network Configuration Discovery (`T1016`), Permission Groups Discovery (`T1069`)
* **Triggering Wazuh Rule IDs:** `100171`, `100172`, `100173`, `100174`, `100175`
* **Triggering Wazuh Rule Groups:** `discovery`, `reconnaissance`
* **SLA Targets:**
  * **MTTD:** < 1 minute (real-time Sysmon Event 1/3 and Apache/Nginx access log correlation)
  * **MTTA:** < 2 minutes (automated n8n enrichment + Ollama triage)
  * **MTTC:** < 3 minutes for external scanner/web-fuzzer IP blocking (`100171`, `100174`); < 15 minutes for HITL internal host isolation or account containment (`100172`, `100173`, `100175`)
  * **MTTR:** < 2 hours (recon artifact removal, scanner verification, and credential/access review)

---

## 2. NIST/SANS 6-Phase Execution Plan

### Phase 1 – Detection

1. **Wazuh Rule Triggers (`/var/ossec/etc/rules/local_rules.xml`):**
   * `100171`: Network port scanning activity detected via Sysmon Event 1 (`nmap`, `masscan`, `rustscan`, PowerShell TCP loop) or rapid multi-port Sysmon Event 3 connection bursts.
   * `100172`: Active Directory graph enumeration via BloodHound / SharpHound (`SharpHound.exe`, `SharpHound.ps1`, `Invoke-BloodHound`, `--CollectionMethod`, `-c All`) captured by Sysmon Event 1.
   * `100173`: Rapid host/AD discovery command burst (frequency >= 4 within 60 seconds from the same user/host) involving `whoami /all`, `nltest /domain_trusts`, `net group "Domain Admins"`, `ipconfig /all`, `arp -a`, or `netstat -ano`.
   * `100174`: Web directory or parameter brute-forcing detected via high-frequency `404`/`403` bursts from a single `srcip` or known fuzzing User-Agents (`gobuster`, `ffuf`, `dirbuster`, `feroxbuster`, `wfuzz`) in Apache/Nginx access logs.
   * `100175`: Composite correlation alert firing when host/AD discovery (`100172`/`100173`) aligns with port scanning (`100171`) on the same endpoint within 5 minutes.
2. **Webhook Trigger:** Forward alerts matching `<group>discovery,reconnaissance</group>` and `<level>8</level>` from `/var/ossec/etc/ossec.conf` to `http://<Ubuntu_Server_IP>:5678/webhook/wazuh-soc-ingest`.
3. **Key JSON Fields Extracted in n8n:** `rule.id`, `rule.level`, `rule.description`, `agent.id`, `agent.name`, `data.srcip`, `data.url`, `data.win.eventdata.image`, `data.win.eventdata.parentImage`, `data.win.eventdata.commandLine`, `data.win.eventdata.processId`, `data.win.eventdata.user`, `data.win.eventdata.destinationIp`, `data.win.eventdata.destinationPort`, `full_log`.

### Phase 2 – Triage & Enrichment

1. **Automated Context & IOC Extraction (n8n Code Node):**
   * Coalesce `attacker_ip` from `data.srcip` (web fuzzing `100174`) or external source/target IPs from `commandLine` / `destinationIp` (`100171`).
   * Extract `parentImage` -> `image` lineage for `100172` and `100173` (e.g., `whoami`/`nltest` spawned by `cmd.exe` from `winword.exe` or `w3wp.exe` is dramatically higher risk than an interactive IT admin terminal).
   * Check `attacker_ip` and `user` against an n8n allowlist of authorized vulnerability scanners (e.g., Nessus, OpenVAS) and IT helpdesk/admin accounts.
2. **Threat Intelligence Enrichment (External IPs Only):**
   * **AbuseIPDB:** If `attacker_ip` is external (non-RFC1918), query `GET https://api.abuseipdb.com/api/v2/check?ipAddress={{attacker_ip}}&maxAgeInDays=90`.
   * **VirusTotal:** Query `GET https://www.virustotal.com/api/v3/ip_addresses/{{attacker_ip}}` (and `/api/v3/files/{{sha256}}` if SharpHound/scanner binary hash is logged).
3. **False Positive Filtering Criteria:**
   * **Rule `100173` (Discovery Burst):** Helpdesk technicians routinely run `ipconfig` and `whoami`; check whether `parentImage` is a standard interactive terminal (`explorer.exe` -> `cmd.exe`) by an IT account vs. a suspicious parent (`powershell`, `mshta`, `rundll32`, Office, or browser) or a non-technical user.
   * **Rule `100171` / `100174` (Scanners & Web Fuzzers):** Verify against the authorized internal vulnerability scanner IP allowlist before blocking.
   * **Rule `100172` (SharpHound / BloodHound):** Treat as **CRITICAL TRUE_POSITIVE** by default unless an active, documented red-team/pentest engagement is underway.
4. **Local AI Triage (`Ollama / llama3`):** Pass normalized command lineage, scanner allowlist status, and AbuseIPDB/VT scores to `http://<Windows11_IP>:11434/api/chat` using the Section 5 System Prompt.

### Phase 3 – Containment

* **Automated Containment (Zero-Touch Execution):**
  * **Trigger Condition:** Rules `100174` (Web Directory Brute-Forcing) or `100171` (External Port Scan) AND `attacker_ip` is external (non-RFC1918) AND NOT on the authorized scanner allowlist AND `Ollama.verdict == "TRUE_POSITIVE"` AND `Ollama.confidence >= 80`.
  * **Action:** Invoke Wazuh Active Response `firewall-drop` on the Ubuntu Server to block `attacker_ip` for 3600 seconds.
* **Human-in-the-Loop (HITL) Containment (Requires Analyst Approval):**
  * **Trigger Condition:**
    * **High-Priority Internal Recon:** Rules `100172` (BloodHound/SharpHound), `100175` (Correlated Multi-Vector Recon), or internal-origin `100171`/`100173` (indicating a compromised internal workstation performing post-exploitation discovery).
  * **Action:** Send an urgent Telegram/Email approval card displaying the `user`, `parentImage -> image`, and executed discovery commands with buttons: `Kill Process & Isolate Host` / `Disable User Account` / `Authorized Admin/Pentest`.
* **Escalation Rules:** Escalate immediately to **Tier 2 / IR Lead** on any confirmed `100172` (BloodHound/SharpHound) or `100175` alert, or if `100173` (discovery burst) is followed within 10 minutes by **Playbook 1** (Credential Dumping) or **Playbook 4** (PsExec/WMI Lateral Movement).

### Phase 4 – Eradication

Execute on the affected Windows 10 endpoint (Run as Administrator in PowerShell) after HITL approval:

```powershell
# 1. Terminate active enumeration or scanning processes (Rules 100171-100172)
Stop-Process -Id <SUSPICIOUS_PID> -Force -ErrorAction SilentlyContinue
Get-Process | Where-Object { $_.ProcessName -match "SharpHound|nmap|masscan|rustscan|gobuster|ffuf" } | Stop-Process -Force

# 2. Locate and delete BloodHound/SharpHound binaries and collected JSON/ZIP AD graph dumps (Rule 100172)
Get-ChildItem -Path C:\Users, C:\Windows\Temp, C:\ProgramData -Include *SharpHound*, *BloodHound*, *_computers.json, *_users.json, *_groups.json, *_BloodHound.zip -Recurse -ErrorAction SilentlyContinue |
  Remove-Item -Force

# 3. Audit parent process and recent PowerShell history for the initiating foothold (Rule 100173)
Get-Content "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt" -Tail 50 -ErrorAction SilentlyContinue

# 4. Revoke active sessions if compromised account was used for internal discovery
query user
logoff <SESSION_ID>
```

### Phase 5 – Recovery

1. **Foothold Verification & Credential Precaution:** Because internal reconnaissance (`100172`, `100173`, `100175`) typically indicates an attacker already has a foothold, audit preceding Wazuh alerts (Phishing `PB-02`, Malware `PB-03`, Brute Force `PB-01`) on the same agent and rotate credentials for the affected user.
2. **Network & Web Hardening:** Keep confirmed external web fuzzers (`100174`) blocked at the firewall/WAF, disable directory listing in Apache/Nginx (`Options -Indexes`), and enable rate limiting (`limit_req_zone` in Nginx or `mod_evasive` in Apache).
3. **Clean State Verification in Wazuh:** Un-isolate the Windows 10 endpoint once eradication completes and monitor Wazuh Discover for 30 minutes under `rule.groups:(discovery OR reconnaissance OR credential_access OR lateral_movement)` to verify zero follow-on activity.

### Phase 6 – Post-Incident

1. **Automated TheHive Case Creation:** n8n opens a TheHive Case (Severity 2 for blocked external web fuzzing `100174`; Severity 3–4 for `100172` SharpHound or `100175` correlated internal recon) attaching `attacker_ip`, `user`, `parentImage`, `commandLine`, and collected artifact paths as Observables.
2. **AI-Assisted Pre-Attack Assessment:** Trigger Ollama (`llama3`) to summarize what internal information the attacker enumerated (AD groups, trusts, open ports, or web paths) so defenders can harden exposed targets proactively.
3. **Human Validation Checklist:**
   * [ ] Confirmed no BloodHound `.zip`/`.json` output archives were exfiltrated (cross-checked with Sysmon Event 3 logs).
   * [ ] Verified whether internal discovery commands were linked to an earlier initial-access alert.
   * [ ] Validated AI summary IOCs against raw Wazuh logs.
4. **Detection Tuning:** Maintain an updated allowlist of authorized vulnerability scanners and IT admin scripts in n8n to keep `100171`, `100173`, and `100174` high-signal.

---

## 3. n8n Workflow Blueprint (Node-by-Node)

1. **`Webhook` (`Wazuh_Alert_Ingest`):** `POST /wazuh-soc-ingest` (Header Auth `X-Wazuh-Token`).
2. **`Switch` (`Route_PB10`):** Matches `{{ $json.body.rule.groups.includes('discovery') || $json.body.rule.groups.includes('reconnaissance') }}`.
3. **`Edit Fields` (`Normalize_PB10_Fields`):** Maps `rule_id`, `rule_level`, `rule_desc`, `agent_id`, `agent_name`, `attacker_ip` (`data.srcip` or `destinationIp`), `parent_image`, `image`, `command_line`, `process_id`, `user`, and `full_log`.
4. **`Code` (`Allowlist_And_Lineage_Check`):** Checks `attacker_ip` against authorized scanner IPs, checks `is_external_ip`, and flags suspicious non-interactive `parent_image` values (e.g., Office, browser, `w3wp`, `mshta`, `rundll32`).
5. **`IF` (`Skip_Authorized_Scanner`):**
   * **True Branch:** Logs silently to audit store and stops (prevents blocking Nessus/OpenVAS).
   * **False Branch:** Proceeds to **Node 6**.
6. **`IF` (`Has_External_IP`):**
   * **True Branch (Parallel):** `HTTP Request` nodes to AbuseIPDB and VirusTotal for `attacker_ip`.
7. **`Merge` (`Combine_PB10_Context`):** Combines normalized telemetry, lineage flags, and TI responses.
8. **`HTTP Request` (`Ollama_Llama3_Recon_Triage`):** `POST http://<Windows11_IP>:11434/api/chat` (`model: llama3`, `format: json`, `temperature: 0.1`) with Section 5 System Prompt.
9. **`Code` (`Parse_Ollama_JSON`):** Parses strict JSON verdict and containment directives.
10. **`IF` (`Auto_Block_External_Scanner_Gate`):**
    * Condition: `{{ ['100171','100174'].includes($('Normalize_PB10_Fields').item.json.rule_id) && $('Allowlist_And_Lineage_Check').item.json.is_external_ip === true && $json.verdict === 'TRUE_POSITIVE' && $json.confidence >= 80 }}`
    * **True Branch:** Calls Wazuh Active Response `firewall-drop` on Ubuntu to block `attacker_ip`.
    * **False Branch:** Sends Telegram HITL approval card (`Wait` node) for `100172` (BloodHound), `100173` (discovery burst), `100175` (correlated recon), or internal port scans.
11. **`HTTP Request` (`Create_TheHive_Case_PB10`):** `POST http://<Ubuntu_IP>:9000/api/v1/case` (tags `["PB-10", "reconnaissance", "discovery"]`).
12. **`Telegram` (`SOC_Final_Notification`):** Posts Case ID, enumerated targets, and containment status to the SOC channel.

---

## 4. Automation Decision Matrix & Manual vs. Automated Table

| NIST Phase | Action | Execution Type | Tool Used | Justification |
| :--- | :--- | :--- | :--- | :--- |
| **Detection** | Capture port scans, SharpHound, discovery bursts, and web fuzzers (`100171`–`100175`) | Fully Automated | Wazuh + Sysmon + Apache/Nginx + n8n | Early reconnaissance detection enables stopping attackers before credential dumping or lateral movement. |
| **Triage & Enrichment** | Filter authorized scanners, analyze parent-child lineage, query AbuseIPDB & VT | Fully Automated | n8n Code + AbuseIPDB / VT APIs | Rapidly distinguishes benign IT troubleshooting or scheduled vulnerability scans from attacker recon. |
| **Triage & Enrichment** | Evaluate internal vs. external recon risk and draft containment guidance | Fully Automated | Local Ollama (`llama3`) | Keeps internal Active Directory group names, domain trusts, and usernames strictly offline. |
| **Containment** | Block external web directory brute-forcer (`100174`) or external port scanner (`100171`) | Fully Automated | Wazuh Active Response (`firewall-drop`) | Low collateral risk for non-allowlisted external IPs; immediately halts automated attack-surface mapping. |
| **Containment** | Kill SharpHound (`100172`), isolate internal host (`100175`), or review discovery bursts (`100173`) | Semi-Automated with Approval | n8n Telegram HITL + Wazuh AR | Internal recon could be an authorized sysadmin or pentester; analyst approval prevents unnecessary host isolation. |
| **Eradication** | Delete SharpHound binaries/JSON dumps, inspect PS history, terminate active sessions | Manual | PowerShell (Admin) | Requires forensic review to identify the initial foothold that enabled internal discovery. |
| **Recovery** | Rotate impacted user credentials, enable web rate-limiting, verify clean Wazuh logs | Manual | Windows/Ubuntu Admin + Wazuh Dashboard | Closes both the exposed web/network surface and any compromised internal account. |
| **Post-Incident** | Create TheHive Case with scanner/AD observables and draft exposure summary | Fully Automated | n8n + TheHive + Ollama (`llama3`) | Standardizes threat intelligence and pre-attack exposure tracking. |
| **Post-Incident** | Validate AI summary, audit preceding alerts for initial access, update scanner allowlists | Manual | SOC Analyst + TheHive | Ensures accurate root-cause correlation and minimizes recurring scanner noise. |

---

## 5. Dedicated Ollama (`llama3`) System Prompt

```text
You are a Senior Tier-2 SOC Analyst specializing in Network Reconnaissance and Active Directory/Host Discovery (MITRE ATT&CK TA0043, TA0007, T1595, T1046, T1087, T1482, T1016, T1069).

Analyze ONLY the provided Wazuh alert JSON, process lineage (parentImage -> image), command line, scanner allowlist status, and AbuseIPDB/VirusTotal data. Do NOT invent IP addresses, domain names, usernames, or tools not present in the input. Use "Unknown" for missing fields.

Evaluation Rules:
1. Rule 100172 (BloodHound/SharpHound) and Rule 100175 (correlated multi-vector recon) are CRITICAL TRUE_POSITIVE unless explicitly marked as an authorized pentest; set requires_human_approval = true for host isolation.
2. Rule 100174 (web directory brute-forcing) and external Rule 100171 (port scan) from non-allowlisted external IPs are MEDIUM/HIGH TRUE_POSITIVE; set auto_block_ip = true.
3. Rule 100173 (host/AD discovery command burst): Classify as HIGH TRUE_POSITIVE if parentImage is suspicious (Office, browser, mshta, rundll32, w3wp) or user is non-admin; classify as SUSPICIOUS (MEDIUM) if run interactively by an admin account. Always set requires_human_approval = true for internal host actions.

Respond ONLY with a single valid JSON object matching this schema:
{
  "verdict": "TRUE_POSITIVE | FALSE_POSITIVE | SUSPICIOUS",
  "confidence": <integer 0-100>,
  "severity": "LOW | MEDIUM | HIGH | CRITICAL",
  "ioc_summary": {
    "attacker_ip": "<string or Unknown>",
    "actor_user": "<string or Unknown>",
    "process_lineage": "<parent -> child, or Unknown>",
    "recon_activity": "<concise summary of commands or scan type>",
    "threat_intel_assessment": "<1-sentence summary of AbuseIPDB/VT findings>"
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
    subgraph Endpoints ["Monitored Assets"]
        W10["Windows 10<br/>(Sysmon 1 & 3: Discovery Burst, SharpHound, Port Scan)"]
        UBU["Ubuntu Web Server<br/>(Apache/Nginx 404 Burst / Fuzzers)"]
    end

    subgraph SIEM ["Ubuntu SIEM"]
        WM["Wazuh Manager<br/>Rules 100171-100175"]
    end

    subgraph SOAR ["Ubuntu SOAR (n8n)"]
        WH["Webhook -> Switch (PB-10)"]
        CHK["Normalize + Scanner Allowlist & Lineage Check"]
        ALLOW{"Authorized Scanner?"}
        TI["AbuseIPDB & VirusTotal (External IP)"]
        LLM["Ollama (llama3) on Win 11"]
        GATE{"External Scanner / Fuzzer?<br/>100171, 100174 & Conf >= 80"}
    end

    subgraph Response ["Containment & Ticketing"]
        DROP["Audit Log & Stop"]
        AR["Wazuh Active Response<br/>firewall-drop External IP"]
        HITL["Telegram HITL Approval<br/>(Isolate Host / Kill SharpHound)"]
        HIVE["TheHive Case Creation<br/>Recon IOCs + AI Summary"]
    end

    W10 --> WM
    UBU --> WM
    WM --> WH --> CHK --> ALLOW
    ALLOW -->|"Yes"| DROP
    ALLOW -->|"No"| TI --> LLM --> GATE
    GATE -->|"Yes (Auto-Block)"| AR --> HIVE
    GATE -->|"No (Internal Recon)"| HITL --> HIVE
```

---

## 7. Safe Simulation & Test Verification Plan

Validate `PB-10-RECON` safely using built-in, non-destructive read-only commands:

1. **Test Case 1 — Safe Host & Network Discovery Burst (Triggers Rule `100173` — Internal HITL Path):**
   * **Action (Windows 10 PowerShell — runs 4 harmless read-only OS info commands within 10 seconds):**
```powershell
whoami /all | Out-Null
ipconfig /all | Out-Null
arp -a | Out-Null
netstat -ano | Out-Null
```
   * **Expected Result:** Sysmon Event 1 logs all 4 discovery commands -> Wazuh frequency correlation fires Rule `100173` -> n8n extracts `parentImage`, `user`, and `commandLine` -> Ollama classifies as `SUSPICIOUS` or `TRUE_POSITIVE` with `"requires_human_approval": true` -> Telegram sends an internal recon review card and TheHive creates a tracking Case.
2. **Test Case 2 — Safe Web Directory Brute-Force Probe (Triggers Rule `100174` — Web Fuzzer Path):**
   * **Action (Run from Windows 10 against your Ubuntu web server — sends 15 rapid harmless requests to non-existent `/soc_test_*` paths with a test User-Agent):**
```powershell
1..15 | ForEach-Object { Invoke-WebRequest -Uri "http://<Ubuntu_Server_IP>/soc_recon_test_$_" -UserAgent "gobuster/soc-capstone-test" -ErrorAction SilentlyContinue }
```
   * **Expected Result:** Apache/Nginx logs 15 rapid `404` responses with the `gobuster` User-Agent -> Wazuh fires Rule `100174` -> n8n extracts `srcip` -> Ollama outputs valid JSON recommending IP block -> TheHive logs the web reconnaissance Case.
3. **Test Case 3 — Synthetic Webhook Test for SharpHound Path (Triggers Rule `100172`):**
   * **Action:** Send a synthetic JSON alert payload for Rule `100172` (`SharpHound.exe -c All`) directly to `http://<Ubuntu_Server_IP>:5678/webhook/wazuh-soc-ingest` via `curl` to verify the `CRITICAL` Ollama verdict, urgent Telegram HITL isolation prompt, and Severity 4 TheHive Case creation without downloading SharpHound onto your lab host.