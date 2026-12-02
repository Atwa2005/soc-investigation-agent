# Playbook 8: Cryptojacking & Unauthorized Resource Hijacking (`PB-08-CRYPTO`)

## 1. Playbook Metadata

* **Playbook ID:** `PB-08-CRYPTO`
* **Playbook Name:** Cryptojacking, Unauthorized Cryptocurrency Mining & Resource Hijacking Response
* **Target Assets:** Windows 10 Endpoint (Wazuh Agent + Sysmon Events 1, 3, 22), Ubuntu Server (`auditd`, `cron`, `systemd`)
* **Severity Mapping:**
  * **Medium (Wazuh Level 10):** Rule `100163` (DNS Query to Known Mining Pool Domain)
  * **High (Wazuh Level 11–12):** Rules `100162` (Outbound Stratum Mining Pool Connection on Ports `3333`, `4444`, `14444`), `100164` (Miner Persistence via Cron, Systemd Service, or Scheduled Task)
  * **Critical (Wazuh Level 12–13):** Rules `100161` (Known Mining Binary Execution — `xmrig`, `minerd`, `cpuminer`), `100165` (Correlated Mining Execution + Pool Connection / Persistence)
* **MITRE ATT&CK Mapping:**
  * **Tactics:** Impact (`TA0040`), Persistence (`TA0003`), Execution (`TA0002`)
  * **Techniques:** Resource Hijacking (`T1496`), Scheduled Task/Job (`T1053` — Cron `T1053.003`, Scheduled Task `T1053.005`), Create or Modify System Process (`T1543` — Systemd Service `T1543.002`, Windows Service `T1543.003`)
* **Triggering Wazuh Rule IDs:** `100161`, `100162`, `100163`, `100164`, `100165`
* **Triggering Wazuh Rule Groups:** `cryptojacking`, `resource_hijacking`
* **SLA Targets:**
  * **MTTD:** < 1 minute (real-time Sysmon 1/3/22 and Linux `auditd` ingestion)
  * **MTTA:** < 2 minutes (automated IOC enrichment and Ollama triage)
  * **MTTC:** < 3 minutes for automated mining process termination & pool IP blocking; < 15 minutes for HITL host isolation / persistence audit
  * **MTTR:** < 2 hours for binary/persistence removal, initial vector patching, and CPU baseline verification

---

## 2. NIST/SANS 6-Phase Execution Plan

### Phase 1 – Detection

1. **Wazuh Rule Triggers (`/var/ossec/etc/rules/local_rules.xml`):**
   * `100161`: Execution of known cryptocurrency mining binaries (`xmrig`, `minerd`, `cpuminer`, `ethminer`, `nbminer`) or stratum CLI arguments (`--donate-level`, `stratum+tcp://`, `-o pool.`) via Sysmon Event 1 or Linux `auditd`.
   * `100162`: Outbound network connection (`Sysmon Event 3` or Linux network audit) to common Stratum mining ports (`3333`, `4444`, `5555`, `14444`, `45700`).
   * `100163`: DNS resolution (`Sysmon Event 22`) targeting known mining pool keywords/domains (`minexmr`, `nanopool`, `supportxmr`, `f2pool`, `hashvault`, `unmineable`, `pool.`).
   * `100164`: Persistence established for a mining binary via Linux `crontab`/`/etc/systemd/system/` or Windows Scheduled Tasks / Services.
   * `100165`: Composite correlation alert triggered when a mining binary (`100161`) or persistence (`100164`) aligns with pool traffic (`100162`/`100163`).
2. **Webhook Trigger:** Forward alerts matching `<group>cryptojacking,resource_hijacking</group>` and `<level>10</level>` from `/var/ossec/etc/ossec.conf` to `http://<Ubuntu_Server_IP>:5678/webhook/wazuh-soc-ingest`.
3. **Key JSON Fields Extracted in n8n:** `rule.id`, `rule.level`, `rule.description`, `agent.id`, `agent.name`, `data.win.eventdata.image`, `data.win.eventdata.commandLine`, `data.win.eventdata.processId`, `data.win.eventdata.hashes`, `data.win.eventdata.destinationIp`, `data.win.eventdata.destinationPort`, `data.win.eventdata.queryName`, `data.audit.exe`, `data.audit.pid`, `full_log`.

### Phase 2 – Triage & Enrichment

1. **Automated IOC Extraction (n8n Code Node):**
   * Extract mining pool domains/IPs and wallet addresses from `commandLine` (`stratum+tcp://<host>:<port>`, `-u <wallet>`), `destinationIp`, and `queryName`.
   * Extract `SHA256` hash from Sysmon `hashes` field (if present).
2. **Threat Intelligence Enrichment:**
   * **AbuseIPDB:** Query `GET https://api.abuseipdb.com/api/v2/check?ipAddress={{pool_ip}}&maxAgeInDays=90` for external pool IPs.
   * **VirusTotal:** Query `GET https://www.virustotal.com/api/v3/domains/{{pool_domain}}`, `GET https://www.virustotal.com/api/v3/ip_addresses/{{pool_ip}}`, and `GET https://www.virustotal.com/api/v3/files/{{sha256}}` (if hash exists).
3. **False Positive Filtering Criteria:**
   * Port `3333` or `4444` (`100162`) can occasionally be used by local developer servers or proxies; verify whether `destinationIp` is external and whether the initiating binary is a known browser/IDE vs. an unknown executable in `/tmp`, `/dev/shm`, `\Temp\`, or `\AppData\`.
   * Treat `100161`, `100164`, and `100165` as high-confidence `TRUE_POSITIVE` unless explicitly authorized in a dedicated lab benchmark.
4. **Local AI Triage (`Ollama / llama3`):** Submit normalized process, network/DNS telemetry, and VT/AbuseIPDB results to `http://<Windows11_IP>:11434/api/chat` using the Section 5 System Prompt.

### Phase 3 – Containment

* **Automated Containment (Zero-Touch Execution):**
  * **Trigger Condition:** Rules `100161`, `100162`, or `100165` AND `Ollama.verdict == "TRUE_POSITIVE"` AND `Ollama.confidence >= 85`.
  * **Action 1 (Kill Active Miner PID):** Invoke Wazuh Active Response (`win-kill-proc` on Windows 10 or `linux-kill-proc` on Ubuntu) passing `processId` / `audit.pid` to immediately stop CPU/GPU exhaustion.
  * **Action 2 (Block Mining Pool IP):** Invoke Wazuh Active Response (`netsh` on Windows 10 / `firewall-drop` on Ubuntu) to drop outbound connections to `pool_ip`.
* **Human-in-the-Loop (HITL) Containment (Requires Analyst Approval):**
  * **Trigger Condition:** Standalone DNS alert (`100163`), persistence detection (`100164`), or any confirmed cryptojacking alert where **root/admin compromise** is suspected (requiring full host isolation to investigate how the miner was deployed).
  * **Action:** Send Telegram/Email HITL card with process path, pool domain/IP, and buttons (`Isolate Host & Audit Entry Vector` / `Kill & Block Only` / `False Positive`).
* **Escalation Rules:** Escalate to **Tier 2 / IR Lead** if the miner runs as `SYSTEM` or `root` (`audit.uid == 0`), or if preceded by a **Playbook 5** (Web/Linux exploit) or **Playbook 1** (Brute Force) alert, since cryptojacking is frequently a symptom of a broader initial-access compromise.

### Phase 4 – Eradication

Execute on the affected Windows 10 or Ubuntu host after containment:

**Windows 10 (Admin PowerShell):**
```powershell
# 1. Terminate active mining processes
Stop-Process -Id <MINER_PID> -Force -ErrorAction SilentlyContinue
Get-Process | Where-Object { $_.ProcessName -match "xmrig|minerd|cpuminer" } | Stop-Process -Force

# 2. Remove miner binary and config files (e.g., config.json)
Remove-Item -Path "<MINER_BINARY_PATH>" -Force -ErrorAction SilentlyContinue

# 3. Inspect and remove malicious Scheduled Tasks or Services (Rule 100164)
Get-ScheduledTask | Where-Object { $_.Actions.Execute -match "xmrig|minerd|Temp|AppData" } |
  Unregister-ScheduledTask -Confirm:$false
sc.exe stop "<MALICIOUS_SERVICE_NAME>"
sc.exe delete "<MALICIOUS_SERVICE_NAME>"
```

**Ubuntu Server (`sudo`):**
```bash
# 1. Terminate active miner processes
sudo kill -9 <MINER_PID>
sudo pkill -9 -f "xmrig|minerd|cpuminer|stratum\+tcp"

# 2. Remove miner binaries from common staging locations
sudo rm -f /tmp/<MINER_BINARY> /dev/shm/<MINER_BINARY>

# 3. Inspect and clean malicious cron jobs and systemd services (Rule 100164)
sudo crontab -l
sudo ls -la /etc/cron.d/ /var/spool/cron/crontabs/
sudo systemctl stop <MALICIOUS_SERVICE>.service
sudo systemctl disable <MALICIOUS_SERVICE>.service
sudo rm -f /etc/systemd/system/<MALICIOUS_SERVICE>.service
sudo systemctl daemon-reload
```

### Phase 5 – Recovery

1. **Close Initial Access Vector:** Cryptojackers rarely appear without an underlying entry point; patch exposed web services, Docker APIs, or weak SSH/RDP credentials discovered during triage.
2. **Network & DNS Hardening:** Add confirmed mining pool domains (`100163`) to internal DNS sinkholes and block outbound Stratum ports (`3333`, `4444`, `14444`) on egress firewalls.
3. **Clean State Verification in Wazuh:** Verify CPU utilization returns to baseline (`top`/`htop` or Task Manager) and monitor Wazuh Discover for 30 minutes under `rule.groups:(cryptojacking OR resource_hijacking OR persistence)` to confirm the miner does not respawn via a hidden watchdog script.

### Phase 6 – Post-Incident

1. **Automated TheHive Case Creation:** n8n creates a TheHive Case (Severity 2 for DNS-only `100163`; Severity 3 for active mining `100161`–`100162`, `100164`–`100165`) attaching pool IPs, pool domains, wallet addresses, and binary hashes as Observables.
2. **AI-Assisted Incident Summary:** Trigger Ollama (`llama3`) to draft a concise technical report linking the miner artifact to any preceding intrusion alerts on the same agent.
3. **Human Validation Checklist:**
   * [ ] Confirmed CPU/GPU usage returned to normal baseline after process termination.
   * [ ] Audited all cron jobs, systemd units, and Scheduled Tasks for hidden respawn watchdogs.
   * [ ] Identified and remediated the initial access vector (e.g., weak SSH, unpatched web app, or phishing download).
4. **Detection Tuning:** Maintain an updated list of mining pool domains/ports in `local_rules.xml` and exclude any verified local dev ports on `100162`.

---

## 3. n8n Workflow Blueprint (Node-by-Node)

1. **`Webhook` (`Wazuh_Alert_Ingest`):** `POST /wazuh-soc-ingest` (Header Auth `X-Wazuh-Token`).
2. **`Switch` (`Route_PB08`):** Matches `{{ $json.body.rule.groups.includes('cryptojacking') || $json.body.rule.groups.includes('resource_hijacking') }}`.
3. **`Edit Fields` (`Normalize_PB08_Fields`):** Maps `rule_id`, `rule_level`, `agent_id`, `agent_name`, `image`, `command_line`, `process_id`, `destination_ip`, `destination_port`, `query_name`, `sha256`, and `full_log`.
4. **`Code` (`Extract_Pool_And_Wallet_IOCs`):** Regex-extracts `pool_domain`, `pool_ip` (checking `is_external_ip`), `stratum_port`, and `wallet_address` from `command_line`/`full_log`/`query_name`.
5. **`IF` (`Has_Enrichable_IOC`):** Checks if `is_external_ip === true || pool_domain !== 'N/A' || sha256 !== 'N/A'`.
   * **True Branch (Parallel):** `HTTP Request` nodes to AbuseIPDB (IP) and VirusTotal (IP / Domain / File Hash).
6. **`Merge` (`Combine_PB08_Context`):** Combines normalized alert fields with TI responses.
7. **`HTTP Request` (`Ollama_Llama3_Crypto_Triage`):** `POST http://<Windows11_IP>:11434/api/chat` (`model: llama3`, `format: json`, `temperature: 0.1`) with Section 5 System Prompt.
8. **`Code` (`Parse_Ollama_JSON`):** Parses strict JSON output.
9. **`IF` (`Auto_Kill_And_Block_Gate`):**
   * Condition: `{{ ['100161','100162','100165'].includes($('Normalize_PB08_Fields').item.json.rule_id) && $json.verdict === 'TRUE_POSITIVE' && $json.confidence >= 85 }}`
   * **True Branch:** Calls Wazuh Active Response to kill `process_id` and block external `pool_ip`, then notifies analyst for persistence/entry-vector audit.
   * **False Branch:** Routes to Telegram HITL approval (`Wait` node) for `100163` (DNS only), `100164` (persistence), or lower-confidence alerts.
10. **`HTTP Request` (`Create_TheHive_Case_PB08`):** `POST http://<Ubuntu_IP>:9000/api/v1/case` (tags `["PB-08", "cryptojacking"]`).
11. **`Telegram` (`SOC_Final_Notification`):** Posts Case ID, pool IOCs, and containment status to the SOC channel.

---

## 4. Automation Decision Matrix & Manual vs. Automated Table

| NIST Phase | Action | Execution Type | Tool Used | Justification |
| :--- | :--- | :--- | :--- | :--- |
| **Detection** | Capture miner binary, Stratum port, mining pool DNS, and persistence alerts (`100161`–`100165`) | Fully Automated | Wazuh + Sysmon + `auditd` + n8n | Continuous monitoring catches resource hijacking before prolonged cloud/hardware cost or downtime occurs. |
| **Triage & Enrichment** | Extract pool domains/IPs/wallets and query VirusTotal & AbuseIPDB | Fully Automated | n8n Code + VT/AbuseIPDB APIs | Rapidly distinguishes malicious mining pools from benign developer traffic. |
| **Triage & Enrichment** | Assess cryptojacking confidence and check for broader intrusion indicators | Fully Automated | Local Ollama (`llama3`) | Keeps internal process paths and host telemetry offline during L1 triage. |
| **Containment** | Kill active miner PID and block external mining pool IP (`100161`, `100162`, `100165`) | Fully Automated | Wazuh Active Response | Low collateral risk; immediately halts CPU exhaustion and pool communication. |
| **Containment** | Isolate host when root/SYSTEM compromise or persistence (`100164`) is detected | Semi-Automated with Approval | n8n Telegram HITL + Wazuh AR | Full host isolation disrupts services; analyst must confirm if the host requires full IR investigation. |
| **Eradication** | Delete miner binaries, clean cron/systemd/Scheduled Tasks, remove watchdog scripts | Manual | PowerShell / Ubuntu CLI | Ensures hidden persistence and respawn scripts are thoroughly audited and removed. |
| **Recovery** | Sinkhole pool domains, patch initial access vector, verify CPU baseline in Wazuh | Manual | DNS / Firewall / Wazuh Dashboard | Prevents immediate reinfection through the same exposed service or credential. |
| **Post-Incident** | Create TheHive Case with pool/wallet observables and draft AI timeline | Fully Automated | n8n + TheHive + Ollama (`llama3`) | Standardizes IOC documentation for future threat hunting. |
| **Post-Incident** | Validate AI summary, review entry vector root cause, tune pool/port rules | Manual | SOC Analyst + TheHive | Human verification ensures no secondary backdoors were missed alongside the miner. |

---

## 5. Dedicated Ollama (`llama3`) System Prompt

```text
You are a Senior Tier-2 SOC Analyst specializing in Cryptojacking and Unauthorized Resource Hijacking (MITRE ATT&CK T1496, T1053, T1543).

Analyze ONLY the provided Wazuh alert JSON, process/network/DNS fields, and VirusTotal/AbuseIPDB enrichment data. Do NOT invent wallet addresses, pool domains, file hashes, or IPs not present in the input. Use "Unknown" for missing fields.

Evaluation Rules:
1. Rules 100161 (known miner binary/stratum CLI) and 100165 (correlated mining activity) are HIGH/CRITICAL TRUE_POSITIVE; set auto_kill_process = true and auto_block_pool_ip = true (if external IP present).
2. Rule 100162 (outbound connection to Stratum ports 3333/4444/14444): Classify as TRUE_POSITIVE if destination is external and initiating process is suspicious; otherwise classify as SUSPICIOUS.
3. Rule 100163 (mining pool DNS query alone) is MEDIUM SUSPICIOUS unless confirmed malicious by VT or paired with active execution; set auto_kill_process = false.
4. Rule 100164 (miner persistence via cron/systemd/schtasks) is HIGH/CRITICAL TRUE_POSITIVE and MUST set requires_human_approval = true for host/entry-vector investigation.

Respond ONLY with a single valid JSON object matching this schema:
{
  "verdict": "TRUE_POSITIVE | FALSE_POSITIVE | SUSPICIOUS",
  "confidence": <integer 0-100>,
  "severity": "LOW | MEDIUM | HIGH | CRITICAL",
  "ioc_summary": {
    "miner_process": "<string or Unknown>",
    "pool_domain_or_ip": "<string or Unknown>",
    "stratum_port": "<string or Unknown>",
    "wallet_address": "<string or None>",
    "threat_intel_assessment": "<1-sentence summary of VT/AbuseIPDB findings>"
  },
  "recommended_containment": {
    "auto_kill_process": <boolean>,
    "auto_block_pool_ip": <boolean>,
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
        W10["Windows 10<br/>(Sysmon 1, 3, 22)"]
        UBU["Ubuntu Server<br/>(auditd / cron / systemd)"]
    end

    subgraph SIEM ["Ubuntu SIEM"]
        WM["Wazuh Manager<br/>Rules 100161-100165"]
    end

    subgraph SOAR ["Ubuntu SOAR (n8n)"]
        WH["Webhook -> Switch (PB-08)"]
        EXT["Normalize & Extract Pool IP/Domain/Wallet"]
        TI["VirusTotal & AbuseIPDB"]
        LLM["Ollama (llama3) on Win 11"]
        GATE{"Active Miner?<br/>100161, 100162, 100165<br/>TRUE_POSITIVE & Conf >= 85"}
    end

    subgraph Response ["Containment & Case Management"]
        AR["Wazuh Active Response<br/>Kill Miner PID + Block Pool IP"]
        HITL["Telegram HITL Approval<br/>(Isolate Host / Persistence Audit)"]
        HIVE["TheHive Case Creation<br/>Pool IOCs + AI Summary"]
    end

    W10 --> WM
    UBU --> WM
    WM --> WH --> EXT --> TI --> LLM --> GATE
    GATE -->|"Yes (Auto-Disrupt)"| AR --> HITL
    GATE -->|"No (Review)"| HITL
    HITL --> HIVE
```

---

## 7. Safe Simulation & Test Verification Plan

Validate `PB-08-CRYPTO` safely without downloading or running any actual cryptocurrency mining software:

1. **Test Case 1 — Safe Mining Pool DNS Pattern Simulation (Rule `100163`):**
   * **Action (Windows 10 PowerShell):** Perform a single harmless DNS lookup against a non-existent subdomain under RFC 2606 `example.com` containing a pool keyword:
```powershell
Resolve-DnsName -Name "pool.minexmr.soc-test.example.com" -ErrorAction SilentlyContinue
```
   * **Expected Result:** Sysmon Event 22 logs `queryName` -> Wazuh fires Rule `100163` -> n8n extracts `pool_domain`, queries VirusTotal, and passes context to Ollama -> Ollama outputs `MEDIUM` / `SUSPICIOUS` with `"auto_kill_process": false` -> TheHive logs the DNS observable cleanly.
2. **Test Case 2 — Safe Stratum Port Connection Test (Rule `100162`):**
   * **Action:** Start a harmless 15-second local listener on Ubuntu (`timeout 15 nc -lvnp 3333`) and run a single port check from Windows 10 (`Test-NetConnection -ComputerName <Ubuntu_Server_IP> -Port 3333`).
   * **Expected Result:** Sysmon Event 3 captures outbound TCP `3333` -> Wazuh fires Rule `100162` -> n8n routes through `PB-08` -> Ollama classifies the alert and TheHive creates a tracking Case with `<Ubuntu_Server_IP>:3333`.
3. **Test Case 3 — Synthetic Webhook Test for Active Miner Path (Rule `100161`):**
   * **Action:** Send a synthetic JSON alert payload (simulating Rule `100161` with RFC 5737 test IP `198.51.100.25`) to `http://<Ubuntu_Server_IP>:5678/webhook/wazuh-soc-ingest` via `curl` to verify the `Auto_Kill_And_Block_Gate` branch, AbuseIPDB/VT lookup, and TheHive Case creation end-to-end without touching live host processes.