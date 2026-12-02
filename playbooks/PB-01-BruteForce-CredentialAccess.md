# Playbook 1: Brute Force & Credential Access (`PB-01-CRED`)

## 1. Playbook Metadata

* **Playbook ID:** `PB-01-CRED`
* **Playbook Name:** Brute Force, Password Spraying & Credential Dumping Response
* **Target Assets:** Windows 10 Endpoint (Wazuh Agent + Sysmon), Ubuntu Server (Wazuh Manager / SSH Host)
* **Severity Mapping:**
  * **Medium / High (Wazuh Level 10–11):** Rules `100101`, `100102`, `100104`, `100108`, `100109`, `100110`
  * **Critical (Wazuh Level 12–13):** Rules `100103` (Password Spraying), `100105` (LSASS Dump), `100106` (SAM/SYSTEM Hive Export), `100107` (NTDS/Shadow Copy Extraction)
* **MITRE ATT&CK Mapping:**
  * **Tactic:** Credential Access (`TA0006`)
  * **Techniques:** Brute Force (`T1110` — Password Guessing `T1110.001`, Password Spraying `T1110.003`), OS Credential Dumping (`T1003` — LSASS Memory `T1003.001`, Security Account Manager `T1003.002`, NTDS `T1003.003`), Steal or Forge Kerberos Tickets (`T1558` — Kerberoasting `T1558.003`)
* **Triggering Wazuh Rule IDs:** `100101`, `100102`, `100103`, `100104`, `100105`, `100106`, `100107`, `100108`, `100109`, `100110`
* **Triggering Wazuh Rule Groups:** `brute_force`, `credential_access` (Sub-groups: `rdp`, `smb`, `password_spray`, `account_lockout`, `lsass_dump`, `sam_access`, `ntds_dump`, `kerberoasting`, `sshd`)
* **SLA Targets:**
  * **MTTD (Mean Time to Detect):** < 1 minute (real-time Sysmon / Windows Security / `sshd` log forwarding)
  * **MTTA (Mean Time to Acknowledge / Automated Triage):** < 2 minutes (automated n8n + Ollama enrichment)
  * **MTTC (Mean Time to Contain):** < 3 minutes for external IP blocking (Automated); < 15 minutes for LSASS/SAM/NTDS host isolation or account lockout/disable (Human-in-the-Loop)
  * **MTTR (Mean Time to Recover):** < 4 hours for credential rotation and host validation

---

## 2. NIST/SANS 6-Phase Execution Plan

### Phase 1 – Detection

1. **Wazuh Rule Triggers:** Alerts fire in `/var/ossec/etc/rules/local_rules.xml` under the parent group `local,soc_capstone,brute_force,credential_access,` across three distinct detection vectors:
   * **Network Authentication Attacks:** `100101` (RDP Logon Type 10, 6 failures/120s), `100102` (SMB Logon Type 3, 8 failures/120s), `100103` (Password Spraying, 6 different users/180s), `100104` (Event ID `4740` Account Lockout), `100109` (SSH brute force, 6 failures/120s), `100110` (SSH invalid user brute force, 6 failures/120s).
   * **OS Credential Dumping (Sysmon):** `100105` (Sysmon Event 10 targeting `\lsass.exe` with `grantedAccess` in `0x1010|0x1410|0x1438|0x143a|0x1fffff`), `100106` (Sysmon Event 1 `reg.exe` saving `sam|system|security`), `100107` (Sysmon Event 1 `ntdsutil.exe`/`vssadmin.exe` running `ifm` or `create shadow`).
   * **Active Directory Kerberos Abuse:** `100108` (Event ID `4769` with RC4 encryption `0x17` excluding `krbtgt` and machine accounts `$`).
2. **Wazuh-to-n8n Webhook Trigger:** Configure `<integration>` in `/var/ossec/etc/ossec.conf` to forward alerts with `<group>brute_force,credential_access</group>` and `<level>10</level>` to `http://<Ubuntu_Server_IP>:5678/webhook/wazuh-soc-ingest`.
3. **Mandatory JSON Fields Extracted in n8n:**
   * **Alert Metadata:** `id`, `timestamp`, `rule.id`, `rule.level`, `rule.description`, `rule.groups`, `rule.mitre.id`, `agent.id`, `agent.name`, `agent.ip`.
   * **Network & Identity Fields:** `data.win.eventdata.ipAddress`, `data.srcip`, `data.win.eventdata.targetUserName`, `data.win.eventdata.targetDomainName`, `data.win.eventdata.logonType`, `data.win.eventdata.serviceName`, `data.win.eventdata.ticketEncryptionType`.
   * **Process & Dumping Fields:** `data.win.eventdata.sourceImage`, `data.win.eventdata.targetImage`, `data.win.eventdata.grantedAccess`, `data.win.eventdata.image`, `data.win.eventdata.commandLine`, `data.win.eventdata.processId`, `data.win.eventdata.user`.

### Phase 2 – Triage & Enrichment

1. **Automated IOC Normalization:** Coalesce the attacker IP from `data.win.eventdata.ipAddress` (Windows) or `data.srcip` (Linux) into a unified `attacker_ip` variable. Extract process hashes (if logged in Sysmon `Hashes`) or binary paths (`sourceImage` / `image`) for credential dumping alerts.
2. **Threat Intelligence Enrichment (External IPs Only):**
   * Check if `attacker_ip` is routable (exclude RFC1918 `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.1`, `::1`).
   * **AbuseIPDB:** Query `GET https://api.abuseipdb.com/api/v2/check?ipAddress={{attacker_ip}}&maxAgeInDays=90` to pull `abuseConfidenceScore`, `totalReports`, `isp`, and `countryCode`.
   * **VirusTotal:** Query `GET https://www.virustotal.com/api/v3/ip_addresses/{{attacker_ip}}` to retrieve `last_analysis_stats.malicious` and `reputation`. For `100105`–`100107`, if a SHA256 hash is present in Sysmon logs, query `GET https://www.virustotal.com/api/v3/files/{{sha256}}`.
3. **False Positive Filtering Criteria:**
   * **Rule `100105` (LSASS Access):** Verify whether `sourceImage` is a known signed AV/EDR or Windows telemetry binary (e.g., `C:\Program Files\Windows Defender\MsMpEng.exe`, `C:\Windows\System32\svchost.exe`, `C:\Windows\System32\WmiPrvSE.exe`) with low-privilege access masks; flag any unsigned binary or binary running from `\Users\`, `\Temp\`, `\AppData\`, or `\Public\` as high-confidence malicious.
   * **Rule `100101`/`100102`/`100109`:** Check if `attacker_ip` belongs to an authorized vulnerability scanner or IT jump box allowlist stored in an n8n static JSON/Data Store.
   * **Rule `100107`:** Confirm whether `vssadmin create shadow` was triggered by an authorized scheduled backup service account during a maintenance window.
4. **Local AI Triage (`Ollama / llama3`):** Pass the normalized alert JSON, AbuseIPDB/VirusTotal enrichment scores, and allowlist check result to `http://<Windows11_IP>:11434/api/chat` using the dedicated system prompt in Section 5. Parse the strict JSON response (`verdict`, `confidence`, `severity`, `recommended_containment`).

### Phase 3 – Containment

Containment is strictly bifurcated to prevent automated business disruption while stopping active attacks immediately:

* **Automated Containment (Zero-Touch Execution):**
  * **Trigger Condition:** Rules `100101`, `100102`, `100103`, `100109`, or `100110` AND `attacker_ip` is NOT on the internal allowlist AND (`AbuseIPDB.abuseConfidenceScore >= 50` OR `VirusTotal.malicious >= 3` OR `Ollama.confidence >= 85`).
  * **Action (Windows 10):** n8n invokes the Wazuh Manager REST API (`PUT /active-response?agents_list={{agent_id}}`) executing `netsh` (`win_route-null` or custom `netsh advfirewall`) to drop all inbound traffic from `attacker_ip` for 3600 seconds.
  * **Action (Ubuntu Server):** n8n invokes Wazuh Active Response `firewall-drop` on the Ubuntu agent (`000`) to add an `iptables`/`nftables` `DROP` rule for `attacker_ip`.
* **Human-in-the-Loop (HITL) Containment (Requires Analyst Approval):**
  * **Trigger Condition:** Rules `100104` (Account Lockout), `100105` (LSASS Dump), `100106` (SAM Export), `100107` (NTDS/VSS Extraction), `100108` (Kerberoasting), OR any brute force alert originating from an **internal RFC1918 IP** (indicating lateral movement/compromised internal host).
  * **Action:** n8n sends an interactive Telegram/Email approval prompt containing the Ollama triage verdict, IOCs, and two callback webhooks (`Approve Containment` / `Reject & Escalate`).
  * **Approved Actions:**
    * Disable targeted/compromised user account (`net user <user> /active:no` or `Disable-ADAccount`).
    * Isolate Windows 10 endpoint from the network via Wazuh Active Response custom script (block all traffic except Wazuh Manager IP on TCP 1514/1515).
* **Escalation Rules:**
  * Immediately escalate to **Tier 2 / Incident Response Lead** if Rule `100105`, `100106`, or `100107` fires with `Ollama.verdict == "TRUE_POSITIVE"`, or if a brute-force rule (`100101`–`100103`, `100109`) is followed within 10 minutes by a successful logon (`Event ID 4624` or SSH `Accepted password`) from the same `attacker_ip`.

### Phase 4 – Eradication

Execute the following commands on the affected host once containment is confirmed:

**Windows 10 Endpoint (Run as Administrator in PowerShell):**
```powershell
# 1. Terminate suspicious credential-dumping process (from Rules 100105-100107)
Stop-Process -Id <SUSPICIOUS_PID> -Force

# 2. Search for and securely delete dumped credential files (SAM, SYSTEM, LSASS .dmp)
Get-ChildItem -Path C:\ -Include *.dmp, *sam*, *system*, *ntds* -Recurse -ErrorAction SilentlyContinue |
  Where-Object { $_.DirectoryName -match "Temp|Public|Users|PerfLogs" } |
  Remove-Item -Force

# 3. Delete unauthorized Volume Shadow Copies created by vssadmin (Rule 100107)
vssadmin list shadows
vssadmin delete shadows /shadow={<SHADOW_ID>} /quiet

# 4. Revoke active Kerberos tickets and force password reset for targeted account (Rules 100103, 100104, 100108)
klist purge
net user <TARGET_USERNAME> <NEW_COMPLEX_TEMP_PASSWORD>
net user <TARGET_USERNAME> /logonpasswordchg:yes

# 5. Force logoff of any unauthorized active RDP/SMB sessions
query user
logoff <SESSION_ID>
```

**Ubuntu Server (Run with `sudo`):**
```bash
# 1. Identify and terminate any unauthorized active SSH sessions from attacker IP (Rules 100109-100110)
who -u
sudo pkill -9 -t <PTS_TTY>

# 2. Check for unauthorized SSH keys added to authorized_keys
sudo find /home /root -name "authorized_keys" -exec ls -la {} \; -exec cat {} \;

# 3. Lock compromised local account or rotate credentials
sudo passwd -l <TARGET_USER>
```

### Phase 5 – Recovery

1. **Account Restoration & Hardening:**
   * Unlock accounts affected by Rule `100104` only after confirming the attacker IP is blocked and the user's password has been rotated out-of-band.
   * For Rule `100108` (Kerberoasting), rotate the targeted service account password **twice** (if domain-joined) to invalidate offline-cracked RC4 hashes, and enforce AES-256 Kerberos encryption (`msDS-SupportedEncryptionTypes = 0x18`).
   * Enforce MFA on RDP/VPN gateways and disable password authentication in `/etc/ssh/sshd_config` (`PasswordAuthentication no`, `PermitRootLogin no`) on Ubuntu.
2. **Host Un-isolation & Firewall Cleanup:**
   * If Windows 10 was isolated, remove the isolation firewall rules and confirm Wazuh Agent heartbeat returns to `active` in the Wazuh Dashboard.
   * Keep the attacker IP block active for at least 24 hours (or permanently on perimeter firewalls if `abuseConfidenceScore >= 80`).
3. **Clean State Verification in Wazuh:**
   * Monitor Wazuh Discover for 30 minutes filtering by `agent.name:<HOST>` and `rule.groups:(brute_force OR credential_access)`.
   * Verify zero recurring Sysmon Event 10 hits against `lsass.exe` and zero failed logon spikes (`60122` / `5716`) from the blocked source IP.

### Phase 6 – Post-Incident

1. **Automated TheHive Case Closure / Update:** n8n automatically creates a TheHive Case (Severity 2 for Brute Force, Severity 3/4 for Credential Dumping) attaching all extracted Observables (`ip`, `username`, `filename`, `hash`), AbuseIPDB/VT reports, and Active Response execution logs.
2. **AI-Assisted Incident Timeline & Report Drafting:** Upon analyst resolution, trigger an n8n sub-workflow sending the TheHive case tasks and Wazuh alert timeline to Ollama (`llama3`) to draft an Executive Summary and Technical Timeline.
3. **Mandatory Human Validation Checklist (Before Closing Ticket):**
   * [ ] Confirmed AI-generated IOCs match raw Wazuh logs (no hallucinated IPs or filenames).
   * [ ] Verified no successful logon (`4624` / SSH `Accepted`) occurred immediately before or after the brute force burst.
   * [ ] Confirmed LSASS/SAM/NTDS artifacts were not exfiltrated (cross-checked with Sysmon Event 3 network logs).
   * [ ] Confirmed user password rotation and session termination completed.
4. **Detection Tuning & Lessons Learned:**
   * Add verified benign LSASS-accessing processes (e.g., signed monitoring tools) to Rule `100105` via `<field name="win.eventdata.sourceImage" negate="yes">` to reduce false positives.
   * Tune `frequency` and `timeframe` on `100101`–`100103` if legitimate users trigger lockouts during password expiry windows.

---

## 3. n8n Workflow Blueprint (Node-by-Node)

1. **Node 1: `Webhook` (`Wazuh_Alert_Ingest`)**
   * **Method:** `POST` | **Path:** `/wazuh-soc-ingest` | **Authentication:** Header Auth (`X-Wazuh-Token`).
2. **Node 2: `Switch` (`Route_By_Playbook_Group`)**
   * **Mode:** Rules (Expression).
   * **Output 0 (`PB-01-CRED`):** `{{ $json.body.rule.groups.includes('brute_force') || $json.body.rule.groups.includes('credential_access') }}`
3. **Node 3: `Edit Fields (Set)` (`Normalize_PB01_Fields`)**
   * `rule_id`: `{{ $json.body.rule.id }}`
   * `rule_level`: `{{ $json.body.rule.level }}`
   * `rule_desc`: `{{ $json.body.rule.description }}`
   * `agent_id`: `{{ $json.body.agent.id }}`
   * `agent_name`: `{{ $json.body.agent.name }}`
   * `attacker_ip`: `{{ $json.body.data?.win?.eventdata?.ipAddress || $json.body.data?.srcip || 'N/A' }}`
   * `target_user`: `{{ $json.body.data?.win?.eventdata?.targetUserName || $json.body.data?.dstuser || 'N/A' }}`
   * `source_image`: `{{ $json.body.data?.win?.eventdata?.sourceImage || $json.body.data?.win?.eventdata?.image || 'N/A' }}`
   * `command_line`: `{{ $json.body.data?.win?.eventdata?.commandLine || 'N/A' }}`
   * `service_name`: `{{ $json.body.data?.win?.eventdata?.serviceName || 'N/A' }}`
   * `is_external_ip`: `{{ !/^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|::1|N\/A)/.test($json.body.data?.win?.eventdata?.ipAddress || $json.body.data?.srcip || 'N/A') }}`
4. **Node 4: `IF` (`Check_External_IP`)**
   * **Condition:** `{{ $json.is_external_ip === true }}`
   * **True Branch:** Proceeds in parallel to **Node 5a** (AbuseIPDB) and **Node 5b** (VirusTotal).
   * **False Branch:** Proceeds directly to **Node 6** (`Merge_Enrichment`) with empty TI placeholders.
5. **Node 5a: `HTTP Request` (`Enrich_AbuseIPDB`)**
   * **URL:** `https://api.abuseipdb.com/api/v2/check`
   * **Query Params:** `ipAddress={{ $json.attacker_ip }}`, `maxAgeInDays=90`
   * **Headers:** `Key: <ABUSEIPDB_API_KEY>`, `Accept: application/json`
6. **Node 5b: `HTTP Request` (`Enrich_VirusTotal_IP`)**
   * **URL:** `https://www.virustotal.com/api/v3/ip_addresses/{{ $json.attacker_ip }}`
   * **Headers:** `x-apikey: <VT_API_KEY>`
7. **Node 6: `Merge` (`Combine_Alert_And_TI`)**
   * **Mode:** Combine by Position (merges `Normalize_PB01_Fields`, `Enrich_AbuseIPDB`, and `Enrich_VirusTotal_IP`).
8. **Node 7: `HTTP Request` (`Ollama_Llama3_Triage`)**
   * **Method:** `POST` | **URL:** `http://<Windows11_IP>:11434/api/chat`
   * **Body (JSON):** Uses `"model": "llama3"`, `"format": "json"`, `"stream": false`, `"options": { "temperature": 0.1 }`, passing the System Prompt (Section 5) and the merged alert + TI payload as the user message.
9. **Node 8: `Code` (`Parse_Ollama_JSON`)**
   * Parses `JSON.parse($input.first().json.message.content)` and validates required keys (`verdict`, `confidence`, `severity`, `recommended_containment`), setting safe defaults if parsing fails.
10. **Node 9: `IF` (`Auto_Contain_Gate`)**
    * **Condition (AND):**
      * `{{ ['100101','100102','100103','100109','100110'].includes($('Normalize_PB01_Fields').item.json.rule_id) }}`
      * `{{ $('Normalize_PB01_Fields').item.json.is_external_ip === true }}`
      * `{{ $json.verdict === 'TRUE_POSITIVE' && $json.confidence >= 80 }}`
    * **True Branch -> Node 10a (`HTTP Request`: `Wazuh_Auth_Token`) -> Node 10b (`HTTP Request`: `Wazuh_Active_Response_BlockIP`):**
      * `PUT https://<Ubuntu_IP>:55000/active-response?agents_list={{ $('Normalize_PB01_Fields').item.json.agent_id }}`
      * Body: `{"command": "firewall-drop", "arguments": ["-", "null", "{{ $('Normalize_PB01_Fields').item.json.attacker_ip }}", "3600"]}` (or `netsh` for Windows agent).
    * **False Branch -> Node 10c (`Telegram` / `Email`: `HITL_Approval_Request`):**
      * Sends alert summary, Ollama reasoning, and interactive Approve/Reject buttons (using n8n `Wait` node with webhook resume) for Credential Dumping (`100105`–`100107`), Kerberoasting (`100108`), Account Lockout (`100104`), or Internal Brute Force.
11. **Node 11: `HTTP Request` (`Create_TheHive_Case`)**
    * **Method:** `POST` | **URL:** `http://<Ubuntu_IP>:9000/api/v1/case`
    * Creates case with title `[PB-01] {{ rule_id }} - {{ rule_desc }}`, severity mapped from Ollama, tags `["PB-01", "credential_access", "{{ rule_id }}"]`, and markdown description containing the Ollama analysis and containment status.
12. **Node 12: `Telegram` (`SOC_Final_Notification`)**
    * Posts concise incident summary, TheHive Case ID, and containment action taken to the SOC Operations channel.

---

## 4. Automation Decision Matrix & Manual vs. Automated Table

| NIST Phase | Action | Execution Type | Tool Used | Justification |
| :--- | :--- | :--- | :--- | :--- |
| **Detection** | Ingest Sysmon, Windows Security, & SSH alerts (`100101`–`100110`) and trigger SOAR webhook | Fully Automated | Wazuh Manager + n8n Webhook | Eliminates alert lag; ensures 24/7 real-time detection of rapid brute force and memory dumps. |
| **Triage & Enrichment** | Extract IOCs and query AbuseIPDB & VirusTotal for external source IPs | Fully Automated | n8n HTTP Request + AbuseIPDB / VT APIs | Instant, repeatable enrichment saves 5–10 minutes per alert without risk of service disruption. |
| **Triage & Enrichment** | Contextualize alert, score false-positive likelihood, and draft containment plan | Fully Automated | Local Ollama (`llama3`) | Provides offline, privacy-preserving L1 triage reasoning on sensitive internal usernames and process paths. |
| **Containment** | Block confirmed malicious external IP (`100101`–`100103`, `100109`–`100110`) | Fully Automated | Wazuh Active Response (`netsh` / `firewall-drop`) | Low collateral risk when scoped to external IPs with high TI/AI confidence; stops active password guessing immediately. |
| **Containment** | Disable user account (`100104`, `100108`) or isolate Windows 10 host (`100105`–`100107`) | Semi-Automated with Approval | n8n Wait/Telegram + Wazuh Active Response | High business impact (risk of self-DoS on VIP accounts or production servers); requires analyst verification before execution. |
| **Containment** | Block internal RFC1918 source IP exhibiting brute force or spraying | Semi-Automated with Approval | n8n Approval + Firewall / Wazuh AR | Internal IP could be a NAT gateway, domain controller, or vulnerability scanner; automated blocking could cause an outage. |
| **Eradication** | Terminate dumping PID, purge `.dmp`/hive files, delete shadow copies, reset passwords | Manual | PowerShell / Windows Admin / Ubuntu SSH | Destructive host-level actions and identity resets require forensic verification to avoid destroying volatile evidence. |
| **Recovery** | Unlock accounts, enforce AES-256/MFA, remove host isolation, verify clean Wazuh logs | Manual | Active Directory / SSH / Wazuh Dashboard | Restoring production access requires out-of-band user verification and confirmation that root cause is eliminated. |
| **Post-Incident** | Create TheHive Case with observables and draft AI incident timeline | Fully Automated | n8n + TheHive API + Ollama (`llama3`) | Automates tedious documentation and guarantees every incident is tracked with standardized metadata. |
| **Post-Incident** | Validate AI report accuracy, tune Wazuh rules, and close TheHive case | Manual | SOC Analyst + TheHive + `local_rules.xml` | Mandatory human oversight prevents AI hallucinations from entering official audit records and ensures safe rule tuning. |

---

## 5. Dedicated Ollama (`llama3`) System Prompt

Paste this directly into the `system` role message of your n8n Ollama HTTP Request node (with `"format": "json"` and `"temperature": 0.1`):

```text
You are a Senior Tier-2 SOC Analyst specializing in Windows and Linux Brute Force and Credential Access incidents (MITRE ATT&CK T1110, T1003, T1558).

Analyze ONLY the provided Wazuh alert JSON and Threat Intelligence (AbuseIPDB / VirusTotal) enrichment data. Do NOT invent IP addresses, usernames, file hashes, process names, or attack steps that are not explicitly present in the input. If a field is "N/A" or missing, state "Unknown" rather than guessing.

Evaluation Rules:
1. Rules 100105 (LSASS access), 100106 (reg.exe SAM/SYSTEM save), and 100107 (ntdsutil/vssadmin) are HIGH/CRITICAL by default unless the sourceImage is a verified standard Windows OS binary (e.g., MsMpEng.exe, svchost.exe) with no suspicious command line.
2. Rules 100101, 100102, 100103, 100109, 100110 from external IPs with AbuseIPDB score >= 50 or VirusTotal malicious >= 3 are TRUE_POSITIVE.
3. Internal RFC1918 IPs conducting brute force or password spraying require human verification before containment (potential lateral movement or misconfigured service).
4. Rule 100108 (Kerberoasting RC4 0x17) targeting non-machine service accounts is SUSPICIOUS or TRUE_POSITIVE and requires credential rotation verification.

You MUST respond with a single valid JSON object matching this exact schema and nothing else (no markdown fences, no commentary):
{
  "verdict": "TRUE_POSITIVE | FALSE_POSITIVE | SUSPICIOUS",
  "confidence": <integer 0-100>,
  "severity": "LOW | MEDIUM | HIGH | CRITICAL",
  "ioc_summary": {
    "attacker_ip": "<string or Unknown>",
    "target_account": "<string or Unknown>",
    "suspicious_process": "<string or Unknown>",
    "threat_intel_assessment": "<concise 1-sentence summary of AbuseIPDB/VT data>"
  },
  "recommended_containment": {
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
    subgraph Endpoints ["Monitored Endpoints"]
        W10["Windows 10 Victim<br/>(Wazuh Agent + Sysmon)"]
        UBU_SSH["Ubuntu Server SSH<br/>(sshd / auth.log)"]
    end

    subgraph SIEM ["SIEM Layer (Ubuntu Server)"]
        WM["Wazuh Manager<br/>Rules 100101-100110<br/>(brute_force, credential_access)"]
    end

    subgraph SOAR ["SOAR Layer (n8n on Ubuntu)"]
        WH["Webhook Trigger<br/>/wazuh-soc-ingest"]
        SW["Switch Node<br/>Group: brute_force / credential_access"]
        NORM["Edit Fields<br/>Normalize IP, User, Process"]
        EXT{"External IP?"}
        TI["HTTP Request (Parallel)<br/>AbuseIPDB & VirusTotal"]
        LLM["HTTP Request<br/>Ollama (llama3) on Win 11<br/>http://Win11_IP:11434"]
        GATE{"Auto-Contain Gate?<br/>Rules 100101-03,09-10<br/>External IP + Conf >= 80"}
    end

    subgraph Response ["Containment & Case Management"]
        AR["Wazuh Active Response<br/>Automated IP Block<br/>(netsh / firewall-drop)"]
        HITL["Telegram / Email Approval<br/>Human-in-the-Loop<br/>(Isolate Host / Disable Account)"]
        HIVE["TheHive Case Creation<br/>Observables + AI Summary"]
    end

    W10 -->|"Sysmon 1/10 & Sec 4625/4740/4769"| WM
    UBU_SSH -->|"SSH Auth Failures"| WM
    WM -->|"JSON Alert Webhook"| WH
    WH --> SW --> NORM --> EXT
    EXT -->|"Yes"| TI --> LLM
    EXT -->|"No (Internal/Host)"| LLM
    LLM --> GATE
    GATE -->|"Yes (Automated)"| AR --> HIVE
    GATE -->|"No (HITL Required)"| HITL --> HIVE
```

---

## 7. Safe Simulation & Test Verification Plan

Execute these non-destructive tests in your lab to validate end-to-end orchestration without harming the host:

### Test Case 1: Linux SSH Brute Force (Triggers Rule `100110` — Automated IP Block Path)
* **Safe Test Command (Run from a secondary lab VM / Kali / Windows 11 — NOT your primary management IP so you don't lock yourself out):**
  ```bash
  for i in {1..7}; do ssh -o BatchMode=yes -o ConnectTimeout=2 nonexistent_soc_test@<Ubuntu_Server_IP> 2>/dev/null; done
  ```
* **Expected Verification:**
  * **Wazuh:** Rule `5710` fires 6+ times, triggering Rule `100110` (`level 10`, `groups: brute_force,sshd,credential_access`).
  * **n8n:** Webhook triggers -> `Switch` routes to `PB-01` -> `Normalize_PB01_Fields` extracts `attacker_ip`. (Note: In a private lab, temporarily set `is_external_ip` override or test with a simulated public IP via `curl` to the n8n webhook to verify AbuseIPDB/VT + Auto-Block).
  * **Ollama (`llama3`):** Returns valid JSON with `"verdict": "TRUE_POSITIVE"` and `"auto_block_ip": true`.
  * **Containment & TheHive:** If external-test enabled, `iptables -L -n` on Ubuntu shows `DROP` for the source IP; TheHive creates a new Case tagged `100110`.

### Test Case 2: Windows SMB Brute Force / Password Spraying (Triggers Rule `100102` / `100103`)
* **Safe Test Command (Run from Ubuntu Server or Kali targeting Windows 10):**
  ```bash
  for u in testuser1 testuser2 testuser3 testuser4 testuser5 testuser6; do
    smbclient //<Windows10_IP>/IPC$ -U "${u}%WrongPass123!" -c "exit" 2>/dev/null
  done
  ```
* **Expected Verification:**
  * **Wazuh:** Windows Security Event `4625` (Wazuh SID `60122`) fires for 6 distinct users within 180s, triggering Rule `100103` (`level 12`, `password_spray`).
  * **n8n & Ollama:** Routes to HITL path (since source IP is internal RFC1918). Ollama classifies as `HIGH`/`CRITICAL` and flags `requires_human_approval: true`.
  * **TheHive & Telegram:** Telegram receives an approval prompt identifying the internal sprayer IP; TheHive logs a Severity 3 Case with all 6 targeted usernames.

### Test Case 3: Safe SAM Registry Export Simulation (Triggers Rule `100106` — HITL Credential Dumping Path)
* **Safe Test Command (Run in standard non-admin `cmd.exe` on Windows 10 — access is denied by Windows, so no actual SAM hive is dumped, but Sysmon Event 1 logs the command line):**
  ```cmd
  reg.exe save HKLM\SAM C:\Users\Public\soc_capstone_test_sam.hiv
  ```
* **Expected Verification:**
  * **Wazuh:** Sysmon Event 1 captures `reg.exe` + `save ... sam`, immediately firing Rule `100106` (`level 13`, `credential_access,sam_access`).
  * **n8n:** Bypasses AbuseIPDB/VT (no attacker IP), sends process telemetry directly to Ollama.
  * **Ollama (`llama3`):** Outputs `"verdict": "TRUE_POSITIVE"`, `"severity": "CRITICAL"`, `"requires_human_approval": true`, with eradication steps referencing `C:\Users\Public\soc_capstone_test_sam.hiv`.
  * **TheHive & Telegram:** High-priority HITL isolation prompt delivered to Telegram; TheHive Case created with `reg.exe` command line observable attached.