# Playbook 4: Data Exfiltration, C2 & Lateral Movement (`PB-04-EXFIL-C2`)

## 1. Playbook Metadata

* **Playbook ID:** `PB-04-EXFIL-C2`
* **Playbook Name:** Data Staging, Cloud/DNS Exfiltration, Command & Control (C2) & Lateral Movement Response
* **Target Assets:** Windows 10 Endpoint (Wazuh Agent + Sysmon Events 1, 3, 22), Internal LAN Targets
* **Severity Mapping:**
  * **Medium (Wazuh Level 10):** Rules `100131` (Sensitive Folder Archiving via `7z`/`rar`/`tar`), `100132` (PowerShell `Compress-Archive` Staging), `100138` (Network Port Scanning / Discovery)
  * **High (Wazuh Level 11):** Rules `100134` (`curl`/`bitsadmin` Upload/Transfer Staging), `100135` (DNS Tunneling Pattern), `100136` (Outbound External Connection from LOLBin/Script Interpreter)
  * **Critical (Wazuh Level 12):** Rules `100133` (`rclone.exe` Cloud Exfiltration), `100137` (Outbound Connection to Common C2/Reverse Shell Ports), `100139` (PsExec Lateral Movement), `100140` (WMI/CIM Lateral Movement)
* **MITRE ATT&CK Mapping:**
  * **Tactics:** Collection (`TA0009`), Exfiltration (`TA0010`), Command and Control (`TA0011`), Discovery (`TA0007`), Lateral Movement (`TA0008`), Execution (`TA0002`)
  * **Techniques:** Archive Collected Data (`T1560`), Exfiltration Over Web Service (`T1567`), Exfiltration Over Alternative Protocol (`T1048`), Application Layer Protocol (`T1071` — DNS `T1071.004`, Web `T1071.001`), Non-Standard Port (`T1571`), Network Service Discovery (`T1046`), Lateral Tool Transfer (`T1570`), Windows Management Instrumentation (`T1047`)
* **Triggering Wazuh Rule IDs:** `100131`, `100132`, `100133`, `100134`, `100135`, `100136`, `100137`, `100138`, `100139`, `100140`
* **Triggering Wazuh Rule Groups:** `exfiltration`, `c2`, `network_attack`, `lateral_movement` (Sub-groups: `data_archiving`, `staging_tool`, `dns_tunneling`, `suspicious_outbound`, `c2_port`, `port_scan`, `discovery`, `psexec`, `wmi`)
* **SLA Targets:**
  * **MTTD (Mean Time to Detect):** < 1 minute (real-time Sysmon Event IDs 1, 3, and 22 ingestion)
  * **MTTA (Mean Time to Acknowledge / Automated Triage):** < 2 minutes (automated destination IP/domain enrichment, DNS entropy check, and Ollama triage)
  * **MTTC (Mean Time to Contain):** < 2 minutes for automated outbound C2 IP block & exfil process kill (`100133`, `100136`, `100137`); < 10 minutes for full host isolation & lateral target scoping (`100139`, `100140`) (Human-in-the-Loop)
  * **MTTR (Mean Time to Recover):** < 4 hours for staged archive cleanup, lateral target verification, and network policy hardening

---

## 2. NIST/SANS 6-Phase Execution Plan

### Phase 1 – Detection

1. **Wazuh Rule Triggers:** Alerts fire in `/var/ossec/etc/rules/local_rules.xml` under the parent group `local,soc_capstone,exfiltration,c2,network_attack,` across three Sysmon telemetry channels:
   * **Sysmon Event ID 1 (Process Creation — Staging, Exfiltration, Discovery & Lateral Movement):**
     * `100131`: `7z`, `7za`, `rar`, or `tar` creating password-protected archives (`-p`) or compressing `\Users\`, `\Documents\`, `\Desktop\`, `\Finance\`, `\HR\`, `\Backup\`, or `\Secrets\`.
     * `100132`: `powershell.exe`/`pwsh.exe` executing `Compress-Archive` against `\Users\`, `\Documents\`, `\Desktop\`, `\Temp\`, or `\Public\`.
     * `100133`: `rclone.exe` executing `copy`, `sync`, `move`, or targeting `mega`, `s3`, `drive`, `ftp`, or `sftp`.
     * `100134`: `curl.exe` or `bitsadmin.exe` using upload/transfer flags (`-T`, `--upload-file`, `-F`, `--data-binary`, `/transfer`, `/upload`, `/addfile`).
     * `100138`: `nmap`, `masscan`, `rustscan`, `nc`, `ncat`, or PowerShell (`Test-NetConnection -Port`, `Net.Sockets.TcpClient`) performing port scans.
     * `100139`: `psexec`, `psexec64`, or `psexesvc` executing remote commands (`\\host`, `-accepteula`, `-s`).
     * `100140`: `wmic.exe` (`/node:... process call create`) or PowerShell (`Invoke-WmiMethod` / `Invoke-CimMethod -ComputerName`) performing remote execution.
   * **Sysmon Event ID 3 (NetworkConnect — C2 & Outbound Beacons):**
     * `100136`: Outbound (`initiated=true`) external connection (non-RFC1918) initiated by `powershell`, `pwsh`, `cmd`, `wscript`, `cscript`, `mshta`, `rundll32`, `regsvr32`, or `certutil`.
     * `100137`: Outbound (`initiated=true`) connection to common C2 / reverse shell ports (`4444`, `4445`, `5555`, `6666`, `8443`, `9001`, `1337`, `31337`).
   * **Sysmon Event ID 22 (DNSEvent — DNS Tunneling):**
     * `100135`: DNS query (`win.eventdata.queryName`) containing a single subdomain label >= 35 characters or 6+ nested subdomain levels.
2. **Wazuh-to-n8n Webhook Trigger:** Forward alerts matching `<group>exfiltration,c2,network_attack</group>` and `<level>10</level>` from `/var/ossec/etc/ossec.conf` to `http://<Ubuntu_Server_IP>:5678/webhook/wazuh-soc-ingest`.
3. **Mandatory JSON Fields Extracted in n8n:**
   * **Alert Metadata:** `id`, `timestamp`, `rule.id`, `rule.level`, `rule.description`, `rule.groups`, `rule.mitre.id`, `agent.id`, `agent.name`, `agent.ip`.
   * **Network & DNS Fields:** `data.win.eventdata.destinationIp`, `data.win.eventdata.destinationPort`, `data.win.eventdata.destinationHostname`, `data.win.eventdata.sourceIp`, `data.win.eventdata.protocol`, `data.win.eventdata.queryName`, `data.win.eventdata.queryResults`.
   * **Process & Lateral Movement Fields:** `data.win.eventdata.image`, `data.win.eventdata.commandLine`, `data.win.eventdata.processId`, `data.win.eventdata.user`, `data.win.eventdata.parentImage`.

### Phase 2 – Triage & Enrichment

1. **Automated IOC Extraction & Root Domain Parsing (n8n Code Node):**
   * **Destination IP:** Coalesce `destinationIp` (from Sysmon Event 3) or regex-extracted external IP from `commandLine` (`100133`, `100134`, `100138`).
   * **Root Domain & Shannon Entropy (Rule `100135`):** Extract the registrable root domain (last two labels, e.g., `evil-c2.com`) from `queryName` and compute Shannon entropy of the leftmost subdomain label to distinguish base32/hex DNS tunneling (entropy > 3.8) from benign CDN/cloud domains (`amazonaws.com`, `akamaiedge.net`, `in-addr.arpa`).
   * **Lateral Target Extraction (Rules `100139`, `100140`):** Regex-extract target hostnames/IPs from `\\<TARGET>`, `/node:<TARGET>`, or `-ComputerName <TARGET>`.
2. **Threat Intelligence Enrichment (External Targets Only):**
   * **AbuseIPDB:** If `destination_ip` is external (non-RFC1918), query `GET https://api.abuseipdb.com/api/v2/check?ipAddress={{destination_ip}}&maxAgeInDays=90`.
   * **VirusTotal:**
     * External IP: `GET https://www.virustotal.com/api/v3/ip_addresses/{{destination_ip}}`.
     * Root Domain (`100135` or URL in `100134`): `GET https://www.virustotal.com/api/v3/domains/{{root_domain}}`.
3. **False Positive Filtering Criteria:**
   * **Rule `100135` (DNS Tunneling):** Filter out known benign high-label infrastructure domains (e.g., `*.in-addr.arpa`, `*.ip6.arpa`, `*.akadns.net`, `*.cloudfront.net`, `*.windowsupdate.com`, `*.microsoft.com`, `*.sophosxl.net`) via an n8n allowlist array before escalating.
   * **Rule `100136` (LOLBin Outbound):** Verify if `certutil.exe` is connecting solely to Microsoft CRL/OCSP endpoints (`ctldl.windowsupdate.com`, `crl.microsoft.com`) or if PowerShell is updating signed modules from `psg-prod-eastus.azureedge.net`.
   * **Rule `100131` / `100132` (Archiving):** Single non-password-protected archive by a normal user without subsequent staging/outbound alerts (`100133`–`100137`) is downgraded to `SUSPICIOUS` / monitoring rather than immediate host isolation.
   * **Rule `100139` / `100140` (PsExec / WMI):** Verify whether `user` is an authorized IT admin workstation on the management allowlist.
4. **Local AI Triage (`Ollama / llama3`):** Pass the normalized alert, DNS entropy score, extracted lateral target host, and VT/AbuseIPDB results to `http://<Windows11_IP>:11434/api/chat` using the Section 5 system prompt.

### Phase 3 – Containment

* **Automated Containment (Zero-Touch Execution):**
  * **Trigger Condition:** Rules `100133` (`rclone`), `100136` (LOLBin external outbound), or `100137` (C2 port outbound) AND `Ollama.verdict == "TRUE_POSITIVE"` AND `Ollama.confidence >= 85` AND destination IP is NOT on the corporate allowlist.
  * **Action 1 (Block Outbound C2 / Exfil IP):** n8n invokes Wazuh Active Response (`netsh` outbound block rule on Windows 10) targeting `destination_ip` immediately to sever active C2 sessions or data exfiltration streams.
  * **Action 2 (Kill Active Exfil / C2 Process):** n8n invokes Wazuh Active Response (`win-kill-proc`) passing `processId` to terminate `rclone.exe`, `curl.exe`, or the beaconing LOLBin (`powershell`, `rundll32`, `mshta`).
* **Human-in-the-Loop (HITL) Containment (Requires Analyst Approval):**
  * **Trigger Condition:**
    * **Emergency Lateral Movement Containment:** Rules `100139` (PsExec) or `100140` (WMI) — requires isolating BOTH the **source Windows 10 host** and investigating/isolating the **extracted remote target host**.
    * **DNS Tunneling / Staging Containment:** Rules `100131`, `100132`, `100134`, `100135`, `100138` where `Ollama.verdict` is `TRUE_POSITIVE` or `SUSPICIOUS`.
    * Any confirmed `100133`/`100136`/`100137` alert where **Full Host Network Isolation** is recommended after initial PID/IP disruption.
  * **Action:** n8n sends an urgent Telegram/Email HITL approval prompt displaying the C2 IP/port, DNS query/entropy, or Lateral Target hostname with interactive buttons (`Isolate Source Host`, `Block Domain/IP Only`, `False Positive`).
* **Escalation Rules:**
  * **Immediate Severity 1 / IR Lead & Network Team Escalation** if:
    * Data archiving (`100131`/`100132`) is followed within 15 minutes by cloud/HTTP/DNS exfiltration (`100133`–`100135`) on the same agent (confirmed active data breach).
    * Lateral movement (`100139`/`100140`) succeeds against another internal endpoint or domain controller.

### Phase 4 – Eradication

Execute the following commands on the Windows 10 endpoint (Run as Administrator in PowerShell) after containment:

```powershell
# 1. Inspect active network connections to the C2/Exfil IP or port and kill owning PID (Rules 100133-100137)
Get-NetTCPConnection | Where-Object { $_.RemoteAddress -eq "<C2_IP>" -or $_.RemotePort -in @(4444,4445,5555,6666,8443,9001,1337,31337) } |
  Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess
Stop-Process -Id <OWNING_PID> -Force -ErrorAction SilentlyContinue

# 2. Terminate and delete unauthorized exfiltration tools (rclone) and config files containing cloud tokens (Rule 100133)
Get-Process -Name rclone -ErrorAction SilentlyContinue | Stop-Process -Force
Get-ChildItem -Path C:\ -Include rclone.exe, rclone.conf -Recurse -ErrorAction SilentlyContinue | Remove-Item -Force

# 3. Clear any active malicious BITS transfer jobs (Rule 100134)
Get-BitsTransfer -AllUsers | Format-List DisplayName, TransferType, FileList, JobState
Get-BitsTransfer -AllUsers | Remove-BitsTransfer

# 4. Locate and remove staged sensitive archives created in Temp/Public/Users (Rules 100131-100132)
Get-ChildItem -Path C:\Users, C:\Windows\Temp -Include *.zip, *.7z, *.rar, *.tar.gz -Recurse -ErrorAction SilentlyContinue |
  Where-Object { $_.LastWriteTime -gt (Get-Date).AddHours(-24) } |
  Select-Object FullName, Length, LastWriteTime
# After forensic hashing/verification, remove malicious staged archive:
Remove-Item -Path "<STAGED_ARCHIVE_PATH>" -Force

# 5. Stop and remove PsExec service remnants on source or lateral target hosts (Rule 100139)
sc.exe stop PSEXESVC
sc.exe delete PSEXESVC
Remove-Item -Path "C:\Windows\PSEXESVC.exe" -Force -ErrorAction SilentlyContinue

# 6. Flush DNS resolver cache after DNS tunneling containment (Rule 100135)
Clear-DnsClientCache
```

### Phase 5 – Recovery

1. **Network & Perimeter Hardening:**
   * Promote confirmed C2 IPs (`100136`, `100137`) and DNS tunneling root domains (`100135`) from temporary host blocks to permanent perimeter firewall blocks and DNS sinkholes.
   * Restrict outbound egress on Windows 10 (block direct outbound SMB TCP 445, non-standard high ports, and enforce internal DNS resolvers only so direct external DNS tunneling fails).
2. **Lateral Target Verification & Credential Rotation:**
   * If `100139` (PsExec) or `100140` (WMI) fired, rotate the compromised administrative credentials used for lateral movement and audit the target host's Wazuh logs for `PSEXESVC` installation or remote WMI child processes (`WmiPrvSE.exe`).
3. **Host Un-isolation & Clean State Verification in Wazuh:**
   * Un-isolate the Windows 10 host once eradication completes and monitor Wazuh Discover for 30–60 minutes filtering by `agent.name:<WIN10_HOST>` and `rule.groups:(exfiltration OR c2 OR network_attack OR lateral_movement)`.
   * Verify zero recurring Sysmon Event 3 beacons to the C2 IP/port and zero high-entropy Sysmon Event 22 queries.

### Phase 6 – Post-Incident

1. **Automated TheHive Case Creation:** n8n creates a TheHive Case (Severity 2 for isolated archiving/port scan `100131`, `100132`, `100138`; Severity 3 for `100134`, `100135`, `100136`; Severity 4 for `100133`, `100137`, `100139`, `100140`), attaching `destination_ip`, `destination_port`, `root_domain`, `lateral_target`, and staged file paths as Observables.
2. **AI-Assisted Breach Impact & Data Loss Assessment Draft:** Trigger Ollama (`llama3`) to summarize what folders were archived (`100131`/`100132`), what transfer tools ran (`100133`/`100134`), and which external endpoints received traffic to support breach notification decisions.
3. **Mandatory Human Validation Checklist (Before Closing Ticket):**
   * [ ] Confirmed whether staged archives (`100131`/`100132`) actually left the network (cross-checked bytes transferred / proxy / firewall logs).
   * [ ] Audited all remote hosts referenced in `100139` (PsExec) or `100140` (WMI) for secondary compromise.
   * [ ] Confirmed `rclone.conf` cloud destination credentials/buckets were documented before deletion for legal/forensic follow-up.
   * [ ] Verified C2 IPs and DNS tunneling domains are sinkholed network-wide.
4. **Detection Tuning & Lessons Learned:**
   * Update the n8n DNS allowlist if legitimate cloud/CDN subdomains triggered `100135`.
   * Restrict WMI/SMB lateral movement between workstations using Windows Firewall host-to-host segmentation rules.

---

## 3. n8n Workflow Blueprint (Node-by-Node)

1. **Node 1: `Webhook` (`Wazuh_Alert_Ingest`)**
   * **Method:** `POST` | **Path:** `/wazuh-soc-ingest` | **Authentication:** Header Auth (`X-Wazuh-Token`).
2. **Node 2: `Switch` (`Route_By_Playbook_Group`)**
   * **Output 3 (`PB-04-EXFIL-C2`):** `{{ $json.body.rule.groups.includes('exfiltration') || $json.body.rule.groups.includes('c2') || $json.body.rule.groups.includes('network_attack') || $json.body.rule.groups.includes('lateral_movement') }}`
3. **Node 3: `Edit Fields (Set)` (`Normalize_PB04_Fields`)**
   * `rule_id`: `{{ $json.body.rule.id }}`
   * `rule_level`: `{{ $json.body.rule.level }}`
   * `rule_desc`: `{{ $json.body.rule.description }}`
   * `agent_id`: `{{ $json.body.agent.id }}`
   * `agent_name`: `{{ $json.body.agent.name }}`
   * `image`: `{{ $json.body.data?.win?.eventdata?.image || 'N/A' }}`
   * `command_line`: `{{ $json.body.data?.win?.eventdata?.commandLine || 'N/A' }}`
   * `process_id`: `{{ $json.body.data?.win?.eventdata?.processId || 'N/A' }}`
   * `destination_ip`: `{{ $json.body.data?.win?.eventdata?.destinationIp || 'N/A' }}`
   * `destination_port`: `{{ $json.body.data?.win?.eventdata?.destinationPort || 'N/A' }}`
   * `query_name`: `{{ $json.body.data?.win?.eventdata?.queryName || 'N/A' }}`
   * `user`: `{{ $json.body.data?.win?.eventdata?.user || 'N/A' }}`
4. **Node 4: `Code` (`Extract_Network_DNS_Lateral_IOCs`)**
   * Computes **Shannon entropy** of the first DNS label if `query_name !== 'N/A'` and extracts `root_domain` (also checks `is_benign_dns_infra` against known CDN/Microsoft/ARPA allowlist).
   * Extracts `target_ip` (coalescing `destination_ip` or external IPv4 from `command_line`) and sets `is_external_ip` (true if non-RFC1918).
   * Extracts `lateral_target` from `\\HOST`, `/node:HOST`, or `-ComputerName HOST` for Rules `100139`/`100140`.
5. **Node 5: `IF` (`Skip_Benign_CDN_DNS`)**
   * **Condition:** `{{ $json.rule_id === '100135' && $json.is_benign_dns_infra === true }}`
   * **True Branch:** Logs silently to low-priority audit trail and stops (prevents DNS alert fatigue).
   * **False Branch:** Proceeds to **Node 6**.
6. **Node 6: `IF` (`Has_External_IP_Or_Domain`)**
   * **Condition:** `{{ $json.is_external_ip === true || $json.root_domain !== 'N/A' }}`
   * **True Branch (Parallel Enrichment):**
     * **Node 7a: `HTTP Request` (`AbuseIPDB_Dest_IP`)** -> `GET https://api.abuseipdb.com/api/v2/check?ipAddress={{ $json.target_ip }}&maxAgeInDays=90` (`continueOnFail: true`).
     * **Node 7b: `HTTP Request` (`VT_Dest_IP`)** -> `GET https://www.virustotal.com/api/v3/ip_addresses/{{ $json.target_ip }}` (`continueOnFail: true`).
     * **Node 7c: `HTTP Request` (`VT_Root_Domain`)** -> `GET https://www.virustotal.com/api/v3/domains/{{ $json.root_domain }}` (`continueOnFail: true`).
   * **False Branch:** Proceeds directly to **Node 8**.
7. **Node 8: `Merge` (`Combine_PB04_Context`)**
   * Merges `Extract_Network_DNS_Lateral_IOCs` with AbuseIPDB and VirusTotal responses.
8. **Node 9: `HTTP Request` (`Ollama_Llama3_ExfilC2_Triage`)**
   * **Method:** `POST` | **URL:** `http://<Windows11_IP>:11434/api/chat`
   * **Body:** `"model": "llama3"`, `"format": "json"`, `"stream": false`, `"options": { "temperature": 0.1 }`, passing Section 5 System Prompt + merged JSON.
9. **Node 10: `Code` (`Parse_Ollama_PB04_JSON`)**
   * Parses strict JSON verdict and containment directives.
10. **Node 11: `Switch` (`Containment_Router_PB04`)**
    * **Output 0 (`Auto_Block_C2_And_Kill_Exfil`):** `{{ ['100133','100136','100137'].includes($('Normalize_PB04_Fields').item.json.rule_id) && $json.verdict === 'TRUE_POSITIVE' && $json.confidence >= 85 }}`
      * Calls **Node 12a (`Wazuh_AR_Block_Outbound_IP`)** (`netsh` outbound block on `target_ip` if external) + **Node 12b (`Wazuh_AR_Kill_PID`)** (`win-kill-proc`), then sends **Node 12c (`HITL_Host_Isolation_Prompt`)**.
    * **Output 1 (`Urgent_Lateral_Movement_HITL`):** `{{ ['100139','100140'].includes($('Normalize_PB04_Fields').item.json.rule_id) }}`
      * Sends urgent Telegram approval card listing both `agent_name` (source) and `lateral_target` (destination) with 1-click isolation buttons.
    * **Output 2 (`Staging_DNS_Scan_HITL`):** `{{ ['100131','100132','100134','100135','100138'].includes($('Normalize_PB04_Fields').item.json.rule_id) }}`
      * Sends analyst triage alert with DNS entropy / archive path / scan command details for HITL review.
11. **Node 13: `HTTP Request` (`Create_TheHive_Case_PB04`)**
    * **Method:** `POST` | **URL:** `http://<Ubuntu_IP>:9000/api/v1/case`
    * Creates Case `[PB-04] {{ rule_id }} - {{ rule_desc }}`, attaching `target_ip`, `destination_port`, `root_domain`, `lateral_target`, and Ollama analysis.
12. **Node 14: `Telegram` (`SOC_Final_Notification`)**
    * Sends final incident alert with TheHive Case ID and automated/pending containment status.

---

## 4. Automation Decision Matrix & Manual vs. Automated Table

| NIST Phase | Action | Execution Type | Tool Used | Justification |
| :--- | :--- | :--- | :--- | :--- |
| **Detection** | Capture Sysmon 1, 3, and 22 exfiltration, C2, DNS, and lateral movement alerts (`100131`–`100140`) | Fully Automated | Wazuh Agent + Sysmon + n8n Webhook | Data exfiltration and C2 beacons occur in seconds; real-time network and process telemetry is critical. |
| **Triage & Enrichment** | Compute DNS subdomain Shannon entropy, filter CDN allowlist, query VT & AbuseIPDB | Fully Automated | n8n Code Node + VT / AbuseIPDB APIs | Eliminates DNS false-positive noise and immediately identifies malicious C2 infrastructure. |
| **Triage & Enrichment** | Correlate process, port, DNS entropy, and TI scores to determine breach risk | Fully Automated | Local Ollama (`llama3`) | Keeps sensitive internal directory paths (`\Finance\`, `\HR\`, `\Secrets\`) and internal hostnames completely offline. |
| **Containment** | Block outbound C2/exfil IP and kill active `rclone`/C2 LOLBin PID (`100133`, `100136`, `100137`) | Fully Automated | Wazuh Active Response (`netsh` / `win-kill-proc`) | Immediately cuts active data loss and C2 command channels with minimal collateral impact when scoped to confirmed external IPs. |
| **Containment** | Isolate source Windows 10 host and scope remote target (`100139`, `100140`) | Semi-Automated with Approval | n8n Urgent Telegram/Wait + Wazuh Active Response | Lateral movement may involve IT admin tools (PsExec/WMI); analyst approval prevents isolating an active admin jump box by mistake. |
| **Containment** | Isolate host on archiving (`100131`–`100132`), DNS tunneling (`100135`), or port scan (`100138`) | Semi-Automated with Approval | n8n Approval + Wazuh Active Response | Users legitimately zip files and admins run `Test-NetConnection`; requires human context before full network isolation. |
| **Eradication** | Delete staged archives, remove `rclone.conf`, clear BITS jobs, remove `PSEXESVC`, flush DNS | Manual | PowerShell (Admin) | Ensures forensic preservation (archive hashing, cloud bucket extraction from `rclone.conf`) before destructive cleanup. |
| **Recovery** | Sinkhole C2 domains/IPs at perimeter, rotate lateral admin credentials, verify clean Wazuh logs | Manual | Firewall / DNS Server / Windows Admin / Wazuh | Perimeter policy changes and multi-host verification require network/security engineering oversight. |
| **Post-Incident** | Create TheHive Case with network/DNS/lateral observables and draft breach impact summary | Fully Automated | n8n + TheHive API + Ollama (`llama3`) | Ensures complete IOC tracking and accelerates regulatory/management breach reporting. |
| **Post-Incident** | Quantify actual data loss, audit remote lateral targets, tune DNS/admin allowlists | Manual | SOC Analyst + Firewall/Proxy Logs + `local_rules.xml` | Determining confirmed data exfiltration volume requires correlating endpoint alerts with network flow logs. |

---

## 5. Dedicated Ollama (`llama3`) System Prompt

Paste this directly into the `system` role message of your n8n Ollama HTTP Request node (with `"format": "json"` and `"temperature": 0.1`):

```text
You are a Senior Tier-2 SOC Analyst and Network Forensics Specialist focusing on Data Exfiltration, Command & Control (C2), DNS Tunneling, and Lateral Movement (MITRE ATT&CK T1560, T1567, T1048, T1071, T1571, T1046, T1570, T1047).

Analyze ONLY the provided Wazuh alert JSON, Sysmon Event 1/3/22 fields, DNS entropy score, and VirusTotal/AbuseIPDB enrichment data. Do NOT invent IP addresses, ports, domains, internal target hostnames, or exfiltrated filenames not present in the input. Use "Unknown" for missing fields.

Evaluation Rules:
1. Rule 100133 (rclone.exe cloud sync/copy) and Rule 100137 (outbound connection to C2 ports 4444/4445/5555/6666/8443/9001/1337/31337) are CRITICAL TRUE_POSITIVE unless explicitly targeting a verified internal lab/admin test server; set auto_block_outbound_ip = true (if external) and auto_kill_process = true.
2. Rule 100136 (LOLBin outbound external connection): If AbuseIPDB >= 25 or VirusTotal malicious >= 1 or process is mshta/rundll32/regsvr32/powershell to an unknown IP, classify as HIGH/CRITICAL TRUE_POSITIVE with auto_block_outbound_ip = true.
3. Rule 100135 (DNS Tunneling): If subdomain Shannon entropy >= 3.8 or VirusTotal flags the root domain, classify as HIGH TRUE_POSITIVE; otherwise classify as SUSPICIOUS for analyst review.
4. Rules 100139 (PsExec) and 100140 (WMI lateral movement) are HIGH/CRITICAL and MUST set requires_human_approval = true and urgent_host_isolation = true so an analyst can verify both the source and lateral target host.
5. Rules 100131, 100132 (archiving), 100134 (curl/bitsadmin), and 100138 (port scan): Classify as SUSPICIOUS or TRUE_POSITIVE based on sensitive paths (Secrets/Finance/HR/Backup) or external upload destinations; set auto_kill_process = false unless clear active external exfiltration is confirmed.

You MUST respond with a single valid JSON object matching this exact schema and nothing else (no markdown fences, no commentary):
{
  "verdict": "TRUE_POSITIVE | FALSE_POSITIVE | SUSPICIOUS",
  "confidence": <integer 0-100>,
  "severity": "LOW | MEDIUM | HIGH | CRITICAL",
  "ioc_summary": {
    "source_process": "<string or Unknown>",
    "destination_ip_port": "<IP:Port Unknown or>",
    "dns_root_domain": "<string or None>",
    "lateral_target_host": "<string or None>",
    "staged_data_path": "<string or None>",
    "threat_intel_assessment": "<concise 1-sentence summary of VT/AbuseIPDB/entropy findings>"
  },
  "recommended_containment": {
    "auto_block_outbound_ip": <boolean>,
    "auto_kill_process": <boolean>,
    "requires_human_approval": <boolean>,
    "urgent_host_isolation": <boolean>,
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
        SYS["Sysmon Events 1, 3 & 22<br/>(Archive/rclone, C2 Outbound, DNS, PsExec/WMI)"]
        WA["Wazuh Agent"]
        SYS --> WA
    end

    subgraph SIEM ["SIEM Layer (Ubuntu Server)"]
        WM["Wazuh Manager<br/>Rules 100131-100140<br/>(exfiltration, c2, network_attack, lateral_movement)"]
    end

    subgraph SOAR ["SOAR Layer (n8n on Ubuntu)"]
        WH["Webhook Trigger<br/>/wazuh-soc-ingest"]
        SW["Switch Node<br/>Group: exfiltration / c2 / network_attack"]
        CODE["Edit Fields + Code Node<br/>DNS Entropy, Root Domain, Lateral Target"]
        CDN{"Benign CDN DNS?<br/>(Rule 100135 Allowlist)"}
        TI["HTTP Request (Parallel)<br/>AbuseIPDB & VirusTotal (IP / Domain)"]
        LLM["HTTP Request<br/>Ollama (llama3) on Win 11<br/>http://Win11_IP:11434"]
        ROUTE{"Containment Router"}
    end

    subgraph Response ["Containment & Case Management"]
        AR["Wazuh Active Response<br/>Block Outbound IP + Kill PID<br/>(Rules 100133, 100136, 100137)"]
        LAT["URGENT Telegram HITL<br/>Isolate Source & Scope Target<br/>(Rules 100139, 100140)"]
        REV["Standard Telegram HITL<br/>Staging / DNS / Scan Review<br/>(Rules 100131-32, 100134-35, 100138)"]
        HIVE["TheHive Case Creation<br/>Network/DNS/Lateral IOCs + AI Report"]
        DROP["Log & Drop Noise"]
    end

    WA -->|"Sysmon 1/3/22 JSON"| WM
    WM -->|"JSON Alert Webhook"| WH
    WH --> SW --> CODE --> CDN
    CDN -->|"Yes"| DROP
    CDN -->|"No"| TI --> LLM --> ROUTE
    ROUTE -->|"Confirmed C2 / Exfil"| AR --> HIVE
    ROUTE -->|"PsExec / WMI Lateral"| LAT --> HIVE
    ROUTE -->|"Staging / DNS / Scan"| REV --> HIVE
```

---

## 7. Safe Simulation & Test Verification Plan

Execute these non-destructive tests on the Windows 10 Victim endpoint to verify Playbook 4 end-to-end:

### Test Case 1: PowerShell Sensitive Folder Archiving (Triggers Rule `100132` — Staging HITL Path)
* **Safe Test Command (Run in PowerShell on Windows 10 — creates a dummy text file in `Documents` and zips it to `Temp`):**
  ```powershell
  Set-Content -Path "$env:USERPROFILE\Documents\soc_dummy_secret.txt" -Value "Non-sensitive capstone test"
  Compress-Archive -Path "$env:USERPROFILE\Documents\soc_dummy_secret.txt" -DestinationPath "$env:TEMP\soc_staged_test.zip" -Force
  ```
* **Expected Verification:**
  * **Wazuh:** Sysmon Event 1 captures `powershell.exe` running `Compress-Archive` on `\Documents\`, triggering Rule `100132` (`level 10`, `exfiltration,data_archiving`).
  * **n8n & Ollama:** Routes to `Staging_DNS_Scan_HITL`; Ollama extracts `staged_data_path` and classifies as `SUSPICIOUS` (`MEDIUM`) without killing the user's shell.
  * **TheHive:** Case created documenting `soc_staged_test.zip`.

### Test Case 2: DNS Tunneling Pattern Simulation (Triggers Rule `100135` — DNS Entropy + VT Domain Path)
* **Safe Test Command (Run in PowerShell on Windows 10 — sends a single harmless DNS lookup with a 40-character high-entropy subdomain against `example.com`, which simply returns `NXDOMAIN`):**
  ```powershell
  Resolve-DnsName -Name "a9f8c7e6d5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0.example.com" -ErrorAction SilentlyContinue
  ```
* **Expected Verification:**
  * **Wazuh:** Sysmon Event 22 captures `queryName` matching `^([a-z0-9_-]{35,}\.|...)`, triggering Rule `100135` (`level 11`, `c2,exfiltration,dns_tunneling`).
  * **n8n:** Code node computes Shannon entropy (~3.85+), extracts `root_domain: example.com`, confirms it is not on the CDN allowlist, and queries VirusTotal for `example.com`.
  * **Ollama (`llama3`) & TheHive:** Flags high subdomain entropy, summarizes VT result for `example.com`, and opens a TheHive Case with `queryName` observable.

### Test Case 3: Outbound Connection to Common C2 Port `4444` (Triggers Rule `100137` — Critical C2 Auto-Block Path)
* **Safe Test Command (Run on Ubuntu Server first to open a harmless temporary listener, then run PowerShell on Windows 10 to initiate a 1-second TCP connect and close):**
  * *On Ubuntu Server (temporary harmless listener):*
```bash
timeout 30 nc -lvnp 4444
```
  * *On Windows 10 (PowerShell):*
```powershell
Test-NetConnection -ComputerName <Ubuntu_Server_IP> -Port 4444
```
* **Expected Verification:**
  * **Wazuh:** Sysmon Event 3 (`initiated=true`, `destinationPort=4444`) immediately fires Rule `100137` (`level 12`, `c2,network_attack,c2_port`) — and `Test-NetConnection -Port` also triggers Rule `100138` (`level 10`, `port_scan`).
  * **n8n & Ollama:** Extracts `destination_ip` and `destination_port: 4444`; Ollama outputs `"verdict": "TRUE_POSITIVE"`, `"severity": "CRITICAL"`, and recommends blocking port `4444` / isolating the host.
  * **TheHive & Telegram:** Severity 4 Case logged in TheHive; Telegram receives C2 port alert.

### Test Case 4: Safe WMI Lateral Movement Command Simulation (Triggers Rule `100140` — Urgent Lateral HITL Path)
* **Safe Test Command (Run in PowerShell on Windows 10 targeting `localhost` with harmless `whoami.exe` — no remote host is touched, yet Sysmon Event 1 logs the exact WMI lateral pattern):**
  ```powershell
  wmic.exe /node:127.0.0.1 process call create "cmd.exe /c whoami"
  ```
* **Expected Verification:**
  * **Wazuh:** Sysmon Event 1 matches `wmic.exe` + `/node:... process call create`, firing Rule `100140` (`level 12`, `lateral_movement,network_attack,wmi`).
  * **n8n & Ollama:** Code node extracts `lateral_target: 127.0.0.1`; routes to `Urgent_Lateral_Movement_HITL`; Ollama outputs `"requires_human_approval": true`, `"urgent_host_isolation": true`.
  * **Cleanup after testing:**
```powershell
Remove-Item "$env:USERPROFILE\Documents\soc_dummy_secret.txt", "$env:TEMP\soc_staged_test.zip" -Force -ErrorAction SilentlyContinue
```