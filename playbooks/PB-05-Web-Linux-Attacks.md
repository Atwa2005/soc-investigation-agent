# Playbook 5: Web & Linux Server Attacks (`PB-05-WEBLINUX`)

## 1. Playbook Metadata

* **Playbook ID:** `PB-05-WEBLINUX`
* **Playbook Name:** Web Application Exploitation, Web Shells, Linux Reverse Shells & Privilege Escalation Response
* **Target Assets:** Ubuntu Server (Apache/Nginx Web Services, `auditd`, `sudo`, Wazuh Manager/Agent) and Monitored Linux Web/Application Hosts
* **Severity Mapping:**
  * **Medium / High (Wazuh Level 10–11):** Rules `100141` (SQL Injection), `100142` (Cross-Site Scripting / XSS), `100143` (Directory Traversal / LFI)
  * **High / Critical (Wazuh Level 12):** Rules `100149` (High-Risk `sudo` Privilege Escalation / GTFOBins), `100150` (SUID/SGID Bit Modification via `chmod`)
  * **Critical (Wazuh Level 13):** Rules `100144` (Web Shell HTTP Command Execution), `100145` (`www-data` UID 33 Spawning Shell/Utility), `100147` (Netcat/Socat Reverse Shell), `100148` (Python/Perl/PHP Reverse Shell)
  * **Emergency / Critical (Wazuh Level 14):** Rule `100146` (Bash Interactive `/dev/tcp` or `/dev/udp` Reverse Shell)
* **MITRE ATT&CK Mapping:**
  * **Tactics:** Initial Access (`TA0001`), Persistence (`TA0003`), Execution (`TA0002`), Privilege Escalation (`TA0004`)
  * **Techniques:** Exploit Public-Facing Application (`T1190`), Server Software Component (`T1505` — Web Shell `T1505.003`), Command and Scripting Interpreter (`T1059` — Unix Shell `T1059.004`, Python `T1059.006`), Abuse Elevation Control Mechanism (`T1548` — Setuid and Setgid `T1548.001`, Sudo and Sudo Caching `T1548.003`)
* **Triggering Wazuh Rule IDs:** `100141`, `100142`, `100143`, `100144`, `100145`, `100146`, `100147`, `100148`, `100149`, `100150`
* **Triggering Wazuh Rule Groups:** `web_attack`, `linux_attack` (Sub-groups: `sqli`, `xss`, `directory_traversal`, `webshell`, `reverse_shell`, `privilege_escalation`, `sudo_abuse`, `suid_abuse`)
* **SLA Targets:**
  * **MTTD (Mean Time to Detect):** < 1 minute (real-time Apache/Nginx access logs, `auditd` execve logs, and `/var/log/auth.log` ingestion)
  * **MTTA (Mean Time to Acknowledge / Automated Triage):** < 2 minutes (automated URL decoding, reverse-shell IP extraction, AbuseIPDB/VT lookup, and Ollama triage)
  * **MTTC (Mean Time to Contain):** < 2 minutes for automated attacker IP blocking (`100141`–`100144`) and reverse-shell remote C2 IP blocking (`100146`–`100148`); < 10 minutes for web service shutdown, `www-data` process kill, or Linux host isolation (`100144`–`100150`) (Human-in-the-Loop)
  * **MTTR (Mean Time to Recover):** < 4 hours for web shell removal, SUID/sudoers cleanup, vulnerability patching, and clean state verification

---

## 2. NIST/SANS 6-Phase Execution Plan

### Phase 1 – Detection

1. **Wazuh Rule Triggers:** Alerts fire in `/var/ossec/etc/rules/local_rules.xml` under the parent group `local,soc_capstone,web_attack,linux_attack,` across three Linux telemetry channels:
   * **Web Access Logs (Wazuh SID `31100` — Apache/Nginx):**
     * `100141`: SQL Injection patterns (`union select`, `or 1=1`, `information_schema`, `sleep(`, `benchmark(`).
     * `100142`: XSS patterns (`<script`, `%3cscript`, `javascript:`, `onerror=`, `onload=`, `alert(`).
     * `100143`: Directory Traversal / LFI (`../`, `..\`, `%2e%2e%2f`, `%2e%2e/` targeting `etc/passwd`, `etc/shadow`, `win.ini`, `boot.ini`).
     * `100144`: Web Shell execution (`\.(php|jsp|asp|aspx)\?.*(cmd|exec|command|shell|system)=`).
   * **Linux `auditd` Telemetry (`<if_group>audit</if_group>`):**
     * `100145`: Web server user (`audit.uid == 33` / `www-data`) executing `/sh`, `/bash`, `/dash`, `/nc`, `/ncat`, `/python`, `/python3`, `/perl`, `/curl`, or `/wget`.
     * `100146`: Bash interactive reverse shell (`/dev/tcp/`, `/dev/udp/`, or `bash -i`).
     * `100147`: `nc`, `ncat`, `netcat`, or `socat` invoked with `-e /bin/`, `exec:`, or `mkfifo`.
     * `100148`: `python`, `python3`, `perl`, or `php` invoked with `pty.spawn`, `subprocess`, `fsockopen`, or `socket.socket`.
     * `100150`: `/chmod` setting SUID/SGID bits (`+s`, `u+s`, `g+s`, or octal `[246][0-7]{3}`).
   * **Linux `sudo` Auth Logs (Wazuh SID `5402`):**
     * `100149`: `sudo` executing GTFOBins / shell-escape commands (`/bin/sh`, `/bin/bash`, `python`, `perl`, `awk`, `find`, `vim`, `nmap`, `chmod +s`) by `dstuser`.
2. **Wazuh-to-n8n Webhook Trigger:** Forward alerts matching `<group>web_attack,linux_attack</group>` and `<level>10</level>` from `/var/ossec/etc/ossec.conf` to `http://<Ubuntu_Server_IP>:5678/webhook/wazuh-soc-ingest`.
3. **Mandatory JSON Fields Extracted in n8n:**
   * **Alert Metadata:** `id`, `timestamp`, `rule.id`, `rule.level`, `rule.description`, `rule.groups`, `rule.mitre.id`, `agent.id`, `agent.name`, `agent.ip`.
   * **Web & Network Fields:** `data.srcip`, `data.url`, `data.protocol`, `data.id` (HTTP status code — e.g., `200` vs `403`/`404` is critical for determining exploit success), `full_log`.
   * **Linux Audit & Sudo Fields:** `data.audit.exe`, `data.audit.uid`, `data.audit.euid`, `data.audit.auid`, `data.audit.pid`, `data.audit.ppid`, `data.audit.command`, `data.dstuser`, `data.srcuser`, `full_log`.

### Phase 2 – Triage & Enrichment

1. **Automated Payload Decoding & IOC Extraction (n8n Code Node):**
   * **URL Decoding (`100141`–`100144`):** Run `decodeURIComponent()` on `data.url` / `full_log` to expose obfuscated SQLi, LFI, and web shell commands (`?cmd=...`). Extract the HTTP response code (`200`, `302`, `403`, `404`, `500`) from `full_log`.
   * **Reverse Shell C2 IP/Port Extraction (`100146`–`100148`):** Regex-parse `full_log` for `/dev/(tcp|udp)/([0-9.]+)/(\d+)` or external IPv4 addresses and ports embedded in `nc`/`python`/`socat` command strings (`c2_ip`, `c2_port`).
   * **Target File Extraction (`100144`, `100150`):** Extract the web shell script path (e.g., `/uploads/shell.php`) or the binary modified by `chmod +s`.
2. **Threat Intelligence Enrichment (External IPs Only):**
   * Coalesce `attacker_ip` from `data.srcip` (web attacks `100141`–`100144`) or `c2_ip` (reverse shells `100146`–`100148`).
   * **AbuseIPDB:** If `attacker_ip` is external (non-RFC1918), query `GET https://api.abuseipdb.com/api/v2/check?ipAddress={{attacker_ip}}&maxAgeInDays=90`.
   * **VirusTotal:** Query `GET https://www.virustotal.com/api/v3/ip_addresses/{{attacker_ip}}`.
3. **False Positive Filtering Criteria:**
   * **Rules `100141`–`100143` (SQLi / XSS / LFI):** Check HTTP status code in `full_log`. A `403`/`404` from an internet scanner indicates a blocked/unsuccessful probe (still worth auto-blocking the IP, but lower internal breach urgency), whereas a `200 OK` response with large byte size indicates **potential successful exploitation**.
   * **Rule `100145` (`www-data` Spawning Shell):** Almost always malicious unless a legacy web app explicitly calls a documented local helper script via `sh`. Any `www-data` execution of `nc`, `ncat`, `python`, `curl`, `wget`, or interactive `bash` is **CRITICAL TRUE_POSITIVE**.
   * **Rule `100149` (`sudo` Abuse) & `100150` (`chmod +s`):** Check if `dstuser` / `audit.auid` is an authorized DevOps/sysadmin during a scheduled maintenance window. `sudo vim`/`find`/`awk` or `chmod +s` on `/bin/bash`, `/usr/bin/python3`, or files in `/tmp` is **CRITICAL TRUE_POSITIVE**.
4. **Local AI Triage (`Ollama / llama3`):** Pass the normalized alert, URL-decoded web request, HTTP status code, `auditd` `full_log`, extracted `c2_ip`, and AbuseIPDB/VT enrichment to `http://<Windows11_IP>:11434/api/chat` using the Section 5 system prompt.

### Phase 3 – Containment

* **Automated Containment (Zero-Touch Execution):**
  * **Trigger Condition 1 (Web Attackers — Rules `100141`–`100144`):** `data.srcip` is external (non-RFC1918) AND NOT on the authorized scanner allowlist AND `Ollama.verdict == "TRUE_POSITIVE"` AND `Ollama.confidence >= 80`.
    * **Action:** n8n invokes Wazuh Active Response `firewall-drop` on the Ubuntu server to immediately `DROP` all traffic from `srcip` via `iptables`/`nftables` for 3600 seconds.
  * **Trigger Condition 2 (Active Reverse Shells — Rules `100146`–`100148`):** External `c2_ip` extracted from `full_log` AND `Ollama.verdict == "TRUE_POSITIVE"` AND `Ollama.confidence >= 85`.
    * **Action:** n8n invokes Wazuh Active Response `firewall-drop` to block outbound traffic to `c2_ip` immediately, severing the attacker's interactive shell.
* **Human-in-the-Loop (HITL) Containment (Requires Analyst Approval):**
  * **Trigger Condition:**
    * **Emergency Host/Service Containment:** Rules `100144` (Web Shell with HTTP `200`), `100145` (`www-data` shell spawn), `100146`–`100148` (Reverse Shells), `100149` (Unauthorized `sudo` GTFOBins), or `100150` (`chmod +s` SUID backdoor).
    * **Internal Web Attacker:** Any `100141`–`100144` originating from an internal RFC1918 IP.
  * **Action:** n8n sends an urgent Telegram/Email approval card showing the decoded web shell URL, `audit.exe`, `full_log`, and `dstuser`, with 1-click buttons: `Stop Web Service & Kill www-data` / `Isolate Linux Host` / `False Positive`.
  * **Approved Actions:**
    * Stop Apache/Nginx (`systemctl stop apache2` / `nginx`) to halt further web shell access while preserving volatile memory/logs.
    * Kill all non-worker shells owned by `www-data` (`pkill -9 -u www-data -f "sh|bash|nc|python|perl"`).
    * Lock compromised local user (`dstuser`) if `100149`/`100150` confirmed.
* **Escalation Rules:**
  * **Immediate Severity 1 / IR Lead Escalation** on any confirmed `100144`–`100150` alert (indicating post-exploitation code execution or root privilege escalation on the Linux server), OR if `100141`–`100143` is followed by `100144` or `100145` within 15 minutes (full web-to-shell kill chain).

### Phase 4 – Eradication

Execute the following commands on the Ubuntu Server (Run with `sudo`) after containment:

```bash
# 1. Inspect and terminate active reverse shells or rogue www-data processes (Rules 100145-100148)
ps -ef | grep -E "www-data|nc |ncat|socat|/dev/tcp|pty\.spawn"
sudo kill -9 <MALICIOUS_PID>
# Check and verify no lingering network sockets remain
sudo ss -tulpn | grep -E "ESTAB|LISTEN"

# 2. Locate, preserve hash/copy for forensics, and remove Web Shells in webroot (Rules 100144-100145)
sudo find /var/www/html -type f \( -name "*.php" -o -name "*.jsp" -o -name "*.asp*" \) -mtime -7 -ls
sudo grep -rnE "(system|exec|shell_exec|passthru|eval|base64_decode)\s*\(" /var/www/html/
# After copying evidence to /root/ir_evidence/, remove the confirmed web shell:
sudo rm -f /var/www/html/<MALICIOUS_WEBSHELL_PATH>

# 3. Strip unauthorized SUID/SGID bits set via chmod +s (Rule 100150)
sudo find / -perm /6000 -type f -mtime -7 2>/dev/null
sudo chmod u-s,g-s <COMPROMISED_BINARY_PATH>

# 4. Audit sudoers, cron jobs, systemd timers, and SSH keys for Linux persistence (Rules 100146-100150)
sudo cat /etc/sudoers
sudo ls -la /etc/sudoers.d/
sudo crontab -l -u www-data 2>/dev/null
sudo crontab -l -u root 2>/dev/null
sudo ls -la /etc/cron.d/ /etc/cron.daily/ /tmp /dev/shm
sudo find /home /root -name "authorized_keys" -mtime -7 -exec ls -la {} \;

# 5. Lock compromised user account and revoke active sudo timestamps (Rule 100149)
sudo passwd -l <COMPROMISED_DSTUSER>
sudo rm -rf /run/sudo/ts/<COMPROMISED_DSTUSER>
```

### Phase 5 – Recovery

1. **Vulnerability Remediation & Hardening:**
   * Patch the vulnerable web application endpoint exploited in `100141`–`100144` (parameterized SQL queries, strict input sanitization, disable PHP `exec`/`system`/`shell_exec`/`passthru` in `php.ini` via `disable_functions`, and set webroot upload directories to non-executable).
   * Remove overly permissive `NOPASSWD` or GTFOBin entries from `/etc/sudoers` (`visudo`) and rotate database credentials (`wp-config.php`, `.env`) if `100141` (SQLi) or `100143` (LFI) succeeded.
2. **Service Restoration & Perimeter Blocking:**
   * Restart the web service (`sudo systemctl start apache2` or `nginx`) only after web shells are removed and the upload/RCE vulnerability is patched.
   * Keep confirmed attacker and reverse-shell C2 IPs blocked via `ufw`/`iptables` or WAF/ModSecurity rules.
3. **Clean State Verification in Wazuh:**
   * Monitor Wazuh Discover for 30–60 minutes filtering by `agent.name:<UBUNTU_HOST>` and `rule.groups:(web_attack OR linux_attack)`.
   * Verify zero recurring `audit.uid:33` shell executions (`100145`), zero reverse-shell signatures (`100146`–`100148`), and normal HTTP `200`/`304` application traffic.

### Phase 6 – Post-Incident

1. **Automated TheHive Case Creation:** n8n creates a TheHive Case (Severity 2 for blocked SQLi/XSS/LFI probes `100141`–`100143`; Severity 4 for Web Shells, Reverse Shells, and Privilege Escalation `100144`–`100150`), attaching `attacker_ip`, `c2_ip`, decoded URI payload, `audit.exe`, `dstuser`, and `full_log` as Observables.
2. **AI-Assisted Full Kill-Chain Report:** Trigger Ollama (`llama3`) to correlate any multi-stage Linux attack sequence (e.g., `100141`/`100143` Initial Access -> `100144`/`100145` Web Shell -> `100146` Reverse Shell -> `100149`/`100150` Root Escalation) into a single Executive & Technical Incident Report.
3. **Mandatory Human Validation Checklist (Before Closing Ticket):**
   * [ ] Confirmed HTTP status codes for `100141`–`100144` were verified against raw Apache/Nginx logs (no AI misinterpretation of `404` vs `200`).
   * [ ] Confirmed `/var/www/html`, `/tmp`, `/dev/shm`, crontabs, and `authorized_keys` are free of secondary backdoors.
   * [ ] Confirmed no unauthorized SUID binaries remain (`find / -perm /6000`).
   * [ ] Confirmed database credentials and compromised Linux user passwords were rotated.
4. **Detection Tuning & Lessons Learned:**
   * Deploy a WAF (e.g., ModSecurity with OWASP CRS) in front of the Ubuntu web server to block `100141`–`100144` inline before requests hit PHP/app code.
   * Add verified internal vulnerability scanner IPs to the n8n allowlist to avoid blocking authorized pentest traffic during scheduled assessments.

---

## 3. n8n Workflow Blueprint (Node-by-Node)

1. **Node 1: `Webhook` (`Wazuh_Alert_Ingest`)**
   * **Method:** `POST` | **Path:** `/wazuh-soc-ingest` | **Authentication:** Header Auth (`X-Wazuh-Token`).
2. **Node 2: `Switch` (`Route_By_Playbook_Group`)**
   * **Output 4 (`PB-05-WEBLINUX`):** `{{ $json.body.rule.groups.includes('web_attack') || $json.body.rule.groups.includes('linux_attack') }}`
3. **Node 3: `Edit Fields (Set)` (`Normalize_PB05_Fields`)**
   * `rule_id`: `{{ $json.body.rule.id }}`
   * `rule_level`: `{{ $json.body.rule.level }}`
   * `rule_desc`: `{{ $json.body.rule.description }}`
   * `agent_id`: `{{ $json.body.agent.id }}`
   * `agent_name`: `{{ $json.body.agent.name }}`
   * `srcip`: `{{ $json.body.data?.srcip || 'N/A' }}`
   * `audit_exe`: `{{ $json.body.data?.audit?.exe || 'N/A' }}`
   * `audit_uid`: `{{ $json.body.data?.audit?.uid || 'N/A' }}`
   * `audit_pid`: `{{ $json.body.data?.audit?.pid || 'N/A' }}`
   * `dstuser`: `{{ $json.body.data?.dstuser || $json.body.data?.srcuser || 'N/A' }}`
   * `full_log`: `{{ $json.body.full_log || 'N/A' }}`
4. **Node 4: `Code` (`Decode_Web_And_Extract_Linux_IOCs`)**
   * URL-decodes `full_log` safely (`try { decodeURIComponent(...) }`) into `decoded_log`.
   * Extracts `http_status` (regex `/"\s+(\d{3})\s+\d+/` on web access logs).
   * Extracts reverse-shell `c2_ip` & `c2_port` from `/dev/(tcp|udp)/([0-9.]+)/(\d+)` or IPv4 patterns in `full_log`.
   * Coalesces `target_ip = srcip !== 'N/A' ? srcip : c2_ip` and computes `is_external_ip` (true if non-RFC1918 and not `N/A`).
5. **Node 5: `IF` (`Has_External_Attacker_IP`)**
   * **Condition:** `{{ $json.is_external_ip === true }}`
   * **True Branch (Parallel Enrichment):**
     * **Node 6a: `HTTP Request` (`AbuseIPDB_Lookup`)** -> `GET https://api.abuseipdb.com/api/v2/check?ipAddress={{ $json.target_ip }}&maxAgeInDays=90` (`continueOnFail: true`).
     * **Node 6b: `HTTP Request` (`VT_IP_Lookup`)** -> `GET https://www.virustotal.com/api/v3/ip_addresses/{{ $json.target_ip }}` (`continueOnFail: true`).
   * **False Branch:** Proceeds directly to **Node 7**.
6. **Node 7: `Merge` (`Combine_PB05_Context`)**
   * Merges `Decode_Web_And_Extract_Linux_IOCs` with AbuseIPDB and VirusTotal results.
7. **Node 8: `HTTP Request` (`Ollama_Llama3_WebLinux_Triage`)**
   * **Method:** `POST` | **URL:** `http://<Windows11_IP>:11434/api/chat`
   * **Body:** `"model": "llama3"`, `"format": "json"`, `"stream": false`, `"options": { "temperature": 0.1 }`, passing Section 5 System Prompt + merged JSON.
8. **Node 9: `Code` (`Parse_Ollama_PB05_JSON`)**
   * Parses strict JSON verdict, severity, and containment flags.
9. **Node 10: `Switch` (`Containment_Router_PB05`)**
   * **Output 0 (`Auto_Block_Web_Or_C2_IP`):** `{{ ['100141','100142','100143','100144','100146','100147','100148'].includes($('Normalize_PB05_Fields').item.json.rule_id) && $('Decode_Web_And_Extract_Linux_IOCs').item.json.is_external_ip === true && $json.verdict === 'TRUE_POSITIVE' && $json.confidence >= 80 }}`
     * Calls **Node 11a (`Wazuh_AR_Firewall_Drop`)**: `PUT https://<Ubuntu_IP>:55000/active-response?agents_list={{ $('Normalize_PB05_Fields').item.json.agent_id }}` with `{"command": "firewall-drop", "arguments": ["-", "null", "{{ $('Decode_Web_And_Extract_Linux_IOCs').item.json.target_ip }}", "3600"]}`.
     * If `rule_id` is `100144`, `100146`, `100147`, or `100148`, also forwards immediately to **Node 11b (`Urgent_Linux_HITL_Approval`)**.
   * **Output 1 (`Urgent_PostExploit_PrivEsc_HITL`):** `{{ ['100144','100145','100146','100147','100148','100149','100150'].includes($('Normalize_PB05_Fields').item.json.rule_id) }}`
     * Sends **URGENT** Telegram/Email approval card (`[CRITICAL - LINUX RCE / PRIV-ESC]`) with 1-click buttons to stop Apache/Nginx, kill `www-data` shells, or lock `dstuser`.
   * **Output 2 (`Internal_Web_Probe_Review`):** Fallback for internal RFC1918 web probes or `SUSPICIOUS` verdicts -> sends standard HITL notification.
10. **Node 12: `HTTP Request` (`Create_TheHive_Case_PB05`)**
    * **Method:** `POST` | **URL:** `http://<Ubuntu_IP>:9000/api/v1/case`
    * Creates Case `[PB-05] {{ rule_id }} - {{ rule_desc }}`, attaches `target_ip`, `audit_exe`, `dstuser`, `decoded_log`, HTTP status code, and Ollama eradication commands.
11. **Node 13: `Telegram` (`SOC_Final_Notification`)**
    * Posts concise incident summary, TheHive Case ID, and automated/pending containment actions.

---

## 4. Automation Decision Matrix & Manual vs. Automated Table

| NIST Phase | Action | Execution Type | Tool Used | Justification |
| :--- | :--- | :--- | :--- | :--- |
| **Detection** | Ingest Apache/Nginx web attacks, `auditd` execve, and `sudo` logs (`100141`–`100150`) | Fully Automated | Wazuh Manager + `auditd` + n8n Webhook | Web-to-root compromises happen in minutes; real-time correlation across web and kernel audit logs is essential. |
| **Triage & Enrichment** | URL-decode payloads, extract HTTP status & reverse-shell C2 IP, query AbuseIPDB & VT | Fully Automated | n8n Code Node + AbuseIPDB / VT APIs | Immediately separates noisy `404` internet scanners from `200 OK` web shells and active reverse shells. |
| **Triage & Enrichment** | Assess exploit severity, GTFOBins abuse, and draft Linux eradication steps | Fully Automated | Local Ollama (`llama3`) | Analyzes raw `full_log` and internal web paths locally without leaking server configurations to external AI APIs. |
| **Containment** | Block external web attacker IP (`100141`–`100144`) or reverse-shell C2 IP (`100146`–`100148`) | Fully Automated | Wazuh Active Response (`firewall-drop`) | Low collateral risk for external malicious IPs; immediately cuts off active scanners, web shell operators, and reverse-shell C2s. |
| **Containment** | Stop Apache/Nginx, kill `www-data` shells (`100145`), or isolate Ubuntu server (`100146`–`100150`) | Semi-Automated with Approval | n8n Urgent Telegram/Wait + Wazuh Active Response | Stopping production web services or isolating the server causes immediate downtime; requires analyst confirmation. |
| **Containment** | Lock local user account (`dstuser`) after `sudo` abuse (`100149`) or `chmod +s` (`100150`) | Semi-Automated with Approval | n8n Approval + Linux SSH / Active Response | Prevents locking out an authorized sysadmin performing emergency troubleshooting. |
| **Eradication** | Delete web shells, strip unauthorized SUID bits, audit crontabs/sudoers/SSH keys | Manual | Ubuntu CLI (`sudo` / `find` / `chmod` / `rm`) | Destructive file deletion and permission changes on a Linux server require forensic preservation and human verification. |
| **Recovery** | Patch web vulnerability, harden `php.ini`/`sudoers`, rotate DB/user credentials, restart web service | Manual | Ubuntu Admin / DevOps / Wazuh Dashboard | Restoring public web services requires confirming the underlying RCE/SQLi entry point is closed. |
| **Post-Incident** | Create TheHive Case with observables and draft multi-stage kill-chain report | Fully Automated | n8n + TheHive API + Ollama (`llama3`) | Automates standardized documentation across web and kernel audit events. |
| **Post-Incident** | Verify HTTP status codes, deploy WAF/ModSecurity rules, tune scanner allowlists | Manual | SOC Analyst + WAF + `local_rules.xml` | Prevents false-positive blocking of authorized scanners and ensures long-term application hardening. |

---

## 5. Dedicated Ollama (`llama3`) System Prompt

Paste this directly into the `system` role message of your n8n Ollama HTTP Request node (with `"format": "json"` and `"temperature": 0.1`):

```text
You are a Senior Tier-2 SOC Analyst and Linux Incident Responder specializing in Web Application Exploitation, Web Shells, Linux Reverse Shells, and Privilege Escalation (MITRE ATT&CK T1190, T1505, T1059, T1548).

Analyze ONLY the provided Wazuh alert JSON, URL-decoded log, HTTP status code, auditd fields (audit_exe, audit_uid, dstuser), and AbuseIPDB/VirusTotal enrichment data. Do NOT invent IP addresses, file paths, usernames, or shell commands not present in the input. Use "Unknown" for missing fields.

Evaluation Rules:
1. Rules 100141 (SQLi), 100142 (XSS), and 100143 (Directory Traversal/LFI): If from an external IP, classify as TRUE_POSITIVE (MEDIUM if HTTP status is 403/404; HIGH if HTTP status is 200 or Unknown) and recommend auto_block_ip = true.
2. Rules 100144 (Web Shell HTTP command) and 100145 (www-data UID 33 spawning shell/utility) are CRITICAL TRUE_POSITIVE; set urgent_service_containment = true and requires_human_approval = true.
3. Rules 100146 (Bash /dev/tcp reverse shell), 100147 (Netcat/Socat reverse shell), and 100148 (Python/Perl/PHP reverse shell) are CRITICAL TRUE_POSITIVE; set auto_block_ip = true (if external C2 IP is present) AND urgent_service_containment = true with requires_human_approval = true.
4. Rules 100149 (High-risk sudo GTFOBins) and 100150 (chmod SUID/SGID bit set) are HIGH/CRITICAL; set requires_human_approval = true so an analyst can verify whether dstuser is an authorized admin before locking the account.

You MUST respond with a single valid JSON object matching this exact schema and nothing else (no markdown fences, no commentary):
{
  "verdict": "TRUE_POSITIVE | FALSE_POSITIVE | SUSPICIOUS",
  "confidence": <integer 0-100>,
  "severity": "LOW | MEDIUM | HIGH | CRITICAL",
  "ioc_summary": {
    "attacker_or_c2_ip": "<string or Unknown>",
    "web_payload_or_command": "<concise decoded URI or audit command, or Unknown>",
    "http_status_code": "<string or N/A>",
    "linux_user_or_uid": "<dstuser or audit_uid, or Unknown>",
    "executable_path": "<audit_exe or Unknown>",
    "threat_intel_assessment": "<concise 1-sentence summary of AbuseIPDB/VT findings>"
  },
  "recommended_containment": {
    "auto_block_ip": <boolean>,
    "requires_human_approval": <boolean>,
    "urgent_service_containment": <boolean>,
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
    subgraph LinuxServer ["Ubuntu Linux Web & Application Server"]
        WEB["Apache / Nginx Access Logs<br/>(SQLi, XSS, LFI, Web Shell)"]
        AUD["Linux auditd & sudo auth.log<br/>(www-data Shell, RevShell, sudo, chmod +s)"]
    end

    subgraph SIEM ["SIEM Layer (Wazuh Manager)"]
        WM["Wazuh Manager<br/>Rules 100141-100150<br/>(web_attack, linux_attack)"]
    end

    subgraph SOAR ["SOAR Layer (n8n on Ubuntu)"]
        WH["Webhook Trigger<br/>/wazuh-soc-ingest"]
        SW["Switch Node<br/>Group: web_attack / linux_attack"]
        DEC["Edit Fields + Code Node<br/>URL-Decode, HTTP Status, C2 IP Extraction"]
        EXT{"External IP?"}
        TI["HTTP Request (Parallel)<br/>AbuseIPDB & VirusTotal"]
        LLM["HTTP Request<br/>Ollama (llama3) on Win 11<br/>http://Win11_IP:11434"]
        ROUTE{"Containment Router"}
    end

    subgraph Response ["Containment & Case Management"]
        AR["Wazuh Active Response<br/>firewall-drop (iptables/nftables)<br/>Block Web Attacker / C2 IP"]
        URG["URGENT Telegram HITL<br/>Stop Web Service / Kill www-data / Lock User<br/>(Rules 100144-100150)"]
        REV["Standard Telegram HITL<br/>Internal Probe Review"]
        HIVE["TheHive Case Creation<br/>Decoded URI + auditd + AI Report"]
    end

    WEB -->|"SID 31100"| WM
    AUD -->|"audit / SID 5402"| WM
    WM -->|"JSON Alert Webhook"| WH
    WH --> SW --> DEC --> EXT
    EXT -->|"Yes"| TI --> LLM
    EXT -->|"No"| LLM
    LLM --> ROUTE
    ROUTE -->|"External Web / C2 IP"| AR --> HIVE
    ROUTE -->|"Web Shell / RevShell / PrivEsc"| URG --> HIVE
    ROUTE -->|"Internal Probe / Suspicious"| REV --> HIVE
```

---

## 7. Safe Simulation & Test Verification Plan

Execute these non-destructive tests against your Ubuntu Server to validate Playbook 5 end-to-end without exploiting any real vulnerability or opening a real shell:

### Test Case 1: SQL Injection & Web Shell URI Probe (Triggers Rules `100141` & `100144` — Web Auto-Block / HITL Path)
* **Safe Test Commands (Run from Windows 10 or a secondary lab VM against your Ubuntu web server — returns harmless `404` while logging exact attack signatures in Apache/Nginx access logs):**
  ```bash
  curl -s "http://<Ubuntu_Server_IP>/index.php?id=1%20UNION%20SELECT%201,2,3" >/dev/null
  curl -s "http://<Ubuntu_Server_IP>/soc_test_shell.php?cmd=whoami" >/dev/null
  ```
* **Expected Verification:**
  * **Wazuh:** Access log rule `31100` matches SQLi (`100141`, `level 11`) and Web Shell URI (`100144`, `level 13`).
  * **n8n:** Code node decodes `%20UNION%20SELECT%201,2,3`, extracts `http_status: 404` and `srcip`, and sends context to Ollama.
  * **Ollama (`llama3`):** Classifies `100141` as `MEDIUM` (noting `404` status) and `100144` as `CRITICAL` (`urgent_service_containment: true`).
  * **TheHive & Telegram:** Creates Cases tagged `100141` and `100144` with decoded URLs attached.

### Test Case 2: Safe `chmod +s` SUID Modification Simulation (Triggers Rule `100150` — Linux Priv-Esc HITL Path)
* **Safe Test Commands (Run on Ubuntu Server on a harmless empty dummy file in `/tmp`, then immediately delete it):**
  ```bash
  touch /tmp/soc_capstone_suid_test
  chmod +s /tmp/soc_capstone_suid_test
  rm -f /tmp/soc_capstone_suid_test
  ```
* **Expected Verification:**
  * **Wazuh:** `auditd` logs `/usr/bin/chmod` with `+s`, immediately firing Rule `100150` (`level 12`, `linux_attack,privilege_escalation,suid_abuse`).
  * **n8n & Ollama:** Extracts `audit_exe: /usr/bin/chmod` and `full_log`; routes to `Urgent_PostExploit_PrivEsc_HITL`; Ollama outputs `"severity": "HIGH"` or `"CRITICAL"`, `"requires_human_approval": true`, with `chmod u-s,g-s /tmp/soc_capstone_suid_test` in `eradication_steps`.
  * **TheHive & Telegram:** Urgent Priv-Esc review card sent to Telegram; Case created in TheHive.

### Test Case 3: Safe `sudo` High-Risk Command Simulation (Triggers Rule `100149`)
* **Safe Test Command (Run on Ubuntu Server — runs `find` harmlessly on `/tmp` via `sudo`, triggering the GTFOBins `sudo` rule without modifying anything):**
  ```bash
  sudo /usr/bin/find /tmp -maxdepth 0
  ```
* **Expected Verification:**
  * **Wazuh:** `/var/log/auth.log` rule `5402` matches `COMMAND=.*find`, firing Rule `100149` (`level 12`, `sudo_abuse`).
  * **n8n, Ollama & TheHive:** Extracts `dstuser` and `full_log`; Ollama flags `requires_human_approval: true` to verify whether the admin account was authorized; TheHive creates a Severity 3 Case.

### Test Case 4: Safe Bash Reverse-Shell Signature Test (Triggers Rule `100146` — Emergency Level 14 Path)
* **Safe Test Command (Run on Ubuntu Server — uses `echo` so no actual network connection or reverse shell is opened, while `auditd` execve logs the `/dev/tcp/` string pattern):**
  ```bash
  /bin/bash -c 'echo "SOC_CAPSTONE_TEST /dev/tcp/198.51.100.10/4444"'
  ```
* **Expected Verification:**
  * **Wazuh:** `auditd` captures `/dev/tcp/` in the command string, firing Rule `100146` (`level 14`, `linux_attack,reverse_shell,execution`).
  * **n8n:** Code node extracts `c2_ip: 198.51.100.10` and `c2_port: 4444` (RFC 5737 documentation test IP), queries AbuseIPDB/VT, and sends to Ollama.
  * **Ollama (`llama3`) & TheHive:** Recognizes `echo` test context or flags Level 14 reverse-shell pattern; Telegram receives an urgent containment prompt and TheHive logs a Severity 4 Case with `198.51.100.10:4444` as an Observable.