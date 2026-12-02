# Playbook 7: Insider Threat & Unauthorized Privilege/Account Abuse (`PB-07-INSIDER`)

## 1. Playbook Metadata

* **Playbook ID:** `PB-07-INSIDER`
* **Playbook Name:** Insider Threat, Unauthorized Account Manipulation & Privilege Abuse Response
* **Target Assets:** Windows 10 Endpoint (Wazuh Agent + Sysmon), Ubuntu Server (Wazuh Manager / Linux Auth)
* **Severity Mapping:**
  * **Medium (Wazuh Level 8–10):** Rules `100158` (Unauthorized Removable Media/USB), `100159` (Off-Hours Sensitive Data Access)
  * **High / Critical (Wazuh Level 11–13):** Rules `100156` (Unauthorized Local/Domain Account Creation), `100157` (Privileged Group Escalation — Administrators / `sudo`), `100160` (Correlated Account Abuse & Data Access)
* **MITRE ATT&CK Mapping:**
  * **Tactics:** Persistence (`TA0003`), Privilege Escalation (`TA0004`), Collection (`TA0009`)
* **Triggering Wazuh Rule IDs:** `100156`, `100157`, `100158`, `100159`, `100160` (mapped from Windows Security and Linux user/group management logs)
* **Triggering Wazuh Rule Groups:** `insider_threat`, `account_manipulation`
* **SLA Targets:**
  * **MTTD:** < 2 minutes
  * **MTTA:** < 5 minutes (automated n8n + Ollama triage)
  * **MTTC:** < 15 minutes (Human-in-the-Loop account disablement and session revocation)
  * **MTTR:** < 4 hours (privilege audit, HR/manager verification, and access restoration)

---

## 2. NIST/SANS 6-Phase Execution Plan

### Phase 1 – Detection

1. **Wazuh Rule Triggers (`/var/ossec/etc/rules/local_rules.xml`):**
   * `100156`: Unauthorized local or domain user account creation (`useradd` / Windows account creation).
   * `100157`: Addition of a user to a privileged group (`Administrators`, `sudo`, `wheel`).
   * `100158`: Insertion or write activity involving unauthorized USB/removable storage devices.
   * `100159`: Access to sensitive directories outside normal working hours.
   * `100160`: Composite correlation alert when account manipulation coincides with off-hours data access or USB usage.
2. **Webhook Trigger:** Forward alerts matching `<group>insider_threat,account_manipulation</group>` and `<level>8</level>` to `http://<Ubuntu_Server_IP>:5678/webhook/wazuh-soc-ingest`.
3. **Key JSON Fields Extracted in n8n:** `rule.id`, `rule.level`, `rule.description`, `agent.id`, `agent.name`, `data.win.eventdata.subjectUserName`, `data.win.eventdata.targetUserName`, `data.dstuser`, `data.srcuser`, `timestamp`.

### Phase 2 – Triage & Enrichment

1. **Context Normalization:** Extract actor account (`subjectUserName`/`srcuser`), target account (`targetUserName`/`dstuser`), target group, host, and local timestamp (flagging off-hours activity).
2. **Enrichment & Allowlist Verification:**
   * Cross-check actor account against an n8n static allowlist of authorized IT admins and active change tickets.
   * If a remote source IP is present in the logon context, query **AbuseIPDB** and **VirusTotal** for external reputation.
3. **False Positive Filtering:**
   * Legitimate IT onboarding or scheduled maintenance performed by approved admin accounts during business hours is downgraded to `LOW` / `FALSE_POSITIVE`.
   * Self-elevation, shadow admin creation, or off-hours USB transfers remain `SUSPICIOUS` or `TRUE_POSITIVE`.
4. **Local AI Triage (`Ollama / llama3`):** Submit normalized identity context and allowlist status to `http://<Windows11_IP>:11434/api/chat` for behavioral risk scoring while keeping sensitive employee PII strictly offline.

### Phase 3 – Containment

* **Automated Containment (Low-Impact Safeguards):**
  * **Trigger Condition:** Rules `100156`–`100160` with an external malicious IP (`AbuseIPDB >= 50` or `VT >= 3`).
  * **Action:** Invoke Wazuh Active Response (`firewall-drop` / `netsh`) to block the external IP immediately.
* **Human-in-the-Loop (HITL) Containment (Primary Control — Mandatory Approval):**
  * **Trigger Condition:** All internal `PB-07` alerts (`100156`–`100160`) involving employee accounts, group changes, or USB devices.
  * **Action:** Send a confidential Telegram/Email HITL approval card to the SOC Lead with options: `Disable Target/Actor Account`, `Revoke Active Sessions`, or `Verified Authorized Change`.
* **Escalation Rules:** Escalate immediately to the **IR Lead, IT Manager, and HR/Legal** if confirmed unauthorized privilege escalation (`100157`) is paired with sensitive data staging or USB activity (`100158`/`100159`).

### Phase 4 – Eradication

Execute only after HITL approval on the affected Windows 10 or Ubuntu host:

**Windows 10 (Admin PowerShell):**
```powershell
# 1. Disable unauthorized newly created account (Rule 100156)
Disable-LocalUser -Name "<TARGET_USER>"

# 2. Remove unauthorized user from Administrators group (Rule 100157)
Remove-LocalGroupMember -Group "Administrators" -Member "<TARGET_USER>"

# 3. Terminate active user sessions
query user
logoff <SESSION_ID>
```

**Ubuntu Server (`sudo`):**
```bash
# 1. Lock unauthorized or compromised account (Rule 100156)
sudo passwd -l <TARGET_USER>

# 2. Remove user from sudo group (Rule 100157)
sudo gpasswd -d <TARGET_USER> sudo

# 3. Terminate active user processes/sessions
sudo pkill -9 -u <TARGET_USER>
```

### Phase 5 – Recovery

1. **Privilege Audit & Policy Enforcement:** Verify local `Administrators` and `/etc/sudoers` membership against approved baselines; enforce USB storage restrictions via Group Policy/udev rules where applicable.
2. **Credential Reset:** Reset passwords and revoke tokens for any impacted accounts before re-enabling legitimate access.
3. **Clean State Verification in Wazuh:** Monitor Wazuh Discover for 30 minutes under `rule.groups:(insider_threat OR account_manipulation)` to confirm no recurring unauthorized group or account changes.

### Phase 6 – Post-Incident

1. **Automated TheHive Case Creation:** n8n opens a restricted-access TheHive Case (Severity 2–4 based on Ollama triage) attaching actor/target usernames, timestamps, and approval audit trails.
2. **AI-Assisted Confidential Summary:** Trigger Ollama (`llama3`) locally to draft a neutral, fact-based timeline suitable for management/HR review.
3. **Human Validation Checklist:**
   * [ ] Confirmed whether an approved IT change ticket existed for the account/group modification.
   * [ ] Verified AI summary contains only factual log entries without speculation on employee intent.
   * [ ] Confirmed unauthorized accounts and group memberships were fully revoked.
4. **Detection Tuning:** Maintain an updated IT admin allowlist in n8n and adjust business-hours thresholds to reduce benign admin noise.

---

## 3. n8n Workflow Blueprint (Node-by-Node)

1. **`Webhook` (`Wazuh_Alert_Ingest`):** `POST /wazuh-soc-ingest` (Header Auth `X-Wazuh-Token`).
2. **`Switch` (`Route_PB07`):** Matches `{{ $json.body.rule.groups.includes('insider_threat') || $json.body.rule.groups.includes('account_manipulation') }}`.
3. **`Edit Fields` (`Normalize_PB07_Fields`):** Maps `rule_id`, `rule_level`, `agent_id`, `agent_name`, `actor_user`, `target_user`, `srcip`, and `timestamp`.
4. **`Code` (`Check_Admin_Allowlist_And_Hours`):** Flags `is_authorized_admin` and `is_off_hours` (outside 08:00–18:00 local time) and checks if `srcip` is external.
5. **`IF` (`Has_External_IP`):**
   * **True Branch:** Parallel `HTTP Request` nodes to AbuseIPDB and VirusTotal.
6. **`Merge` (`Combine_PB07_Context`):** Merges normalized identity fields, allowlist/off-hours flags, and optional TI data.
7. **`HTTP Request` (`Ollama_Llama3_Insider_Triage`):** `POST http://<Windows11_IP>:11434/api/chat` (`model: llama3`, `format: json`, `temperature: 0.1`) with Section 5 System Prompt.
8. **`Code` (`Parse_Ollama_JSON`):** Parses strict JSON output.
9. **`IF` (`External_IP_AutoBlock_Gate`):**
   * **True Branch (External Malicious IP):** Calls Wazuh Active Response `firewall-drop` / `netsh`, then proceeds to HITL.
   * **False Branch (Internal Account Action):** Routes directly to **Telegram/Email HITL Approval (`Wait` node)** for manual verification before any account disablement.
10. **`HTTP Request` (`Create_TheHive_Case_PB07`):** `POST http://<Ubuntu_IP>:9000/api/v1/case` (tags `["PB-07", "insider_threat", "confidential"]`).
11. **`Telegram` (`SOC_Lead_Notification`):** Delivers restricted alert summary and TheHive Case ID.

---

## 4. Automation Decision Matrix & Manual vs. Automated Table

| NIST Phase | Action | Execution Type | Tool Used | Justification |
| :--- | :--- | :--- | :--- | :--- |
| **Detection** | Capture account creation, group changes, USB, and off-hours alerts (`100156`–`100160`) | Fully Automated | Wazuh + n8n Webhook | Ensures continuous auditing of privileged identity changes. |
| **Triage & Enrichment** | Check admin allowlist, off-hours flag, and optional external IP TI | Fully Automated | n8n Code + VT/AbuseIPDB | Rapidly separates routine IT administration from anomalous behavior. |
| **Triage & Enrichment** | Score behavioral risk and summarize identity timeline | Fully Automated | Local Ollama (`llama3`) | Preserves strict confidentiality of employee PII offline. |
| **Containment** | Block malicious external IP if associated with account abuse | Fully Automated | Wazuh Active Response | Stops remote unauthorized access with low collateral risk. |
| **Containment** | Disable employee account, revoke sessions, or remove admin rights | Semi-Automated with Approval | n8n HITL + Admin CLI | Prevents accidental business/HR disruption from legitimate IT changes. |
| **Eradication** | Remove unauthorized accounts, strip group memberships, kill sessions | Manual | PowerShell / Ubuntu CLI | Requires confirmed approval and accurate change verification. |
| **Recovery** | Audit group baselines, enforce USB policies, rotate credentials | Manual | OS Admin / Wazuh Dashboard | Ensures least-privilege compliance before closing incident. |
| **Post-Incident** | Create confidential TheHive Case and draft factual timeline | Fully Automated | n8n + TheHive + Ollama (`llama3`) | Standardizes audit-ready documentation. |
| **Post-Incident** | Coordinate with HR/IT, validate AI timeline, update allowlists | Manual | SOC Lead + TheHive | Sensitive personnel incidents require human governance. |

---

## 5. Dedicated Ollama (`llama3`) System Prompt

```text
You are a Senior Tier-2 SOC Analyst specializing in Insider Threat and Account Manipulation triage (MITRE ATT&CK TA0003, TA0004, TA0009).

Analyze ONLY the provided Wazuh alert JSON, allowlist/off-hours flags, and enrichment data. Do NOT speculate on employee motives or invent usernames, tickets, or files not present in the input. Use "Unknown" for missing fields.

Evaluation Rules:
1. Rules 100156 (account creation) and 100157 (privileged group addition) by a non-allowlisted actor or during off-hours are HIGH/CRITICAL SUSPICIOUS or TRUE_POSITIVE; always set requires_human_approval = true.
2. Rules 100158 (USB) and 100159 (off-hours access) alone are MEDIUM SUSPICIOUS unless correlated with account manipulation (100160), which elevates to HIGH/CRITICAL.
3. Never recommend automated disabling of internal employee accounts without human approval.

Respond ONLY with a single valid JSON object matching this schema:
{
  "verdict": "TRUE_POSITIVE | FALSE_POSITIVE | SUSPICIOUS",
  "confidence": <integer 0-100>,
  "severity": "LOW | MEDIUM | HIGH | CRITICAL",
  "ioc_summary": {
    "actor_account": "<string or Unknown>",
    "target_account": "<string or Unknown>",
    "action_observed": "<concise description>",
    "threat_intel_assessment": "<1-sentence summary or N/A>"
  },
  "recommended_containment": {
    "auto_block_ip": <boolean>,
    "requires_human_approval": true,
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
        W10["Windows 10<br/>(Account/Group/USB Logs)"]
        UBU["Ubuntu Server<br/>(useradd / usermod / sudo)"]
    end

    subgraph SIEM ["Ubuntu SIEM"]
        WM["Wazuh Manager<br/>Rules 100156-100160"]
    end

    subgraph SOAR ["Ubuntu SOAR (n8n)"]
        WH["Webhook -> Switch (PB-07)"]
        CHK["Normalize + Allowlist & Off-Hours Check"]
        TI["AbuseIPDB / VT (If External IP)"]
        LLM["Ollama (llama3) on Win 11"]
        GATE{"External Malicious IP?"}
    end

    subgraph Response ["Containment & Case Management"]
        AR["Wazuh Active Response<br/>Block External IP"]
        HITL["Confidential Telegram HITL<br/>(Disable Account / Revoke Group)"]
        HIVE["TheHive Restricted Case<br/>+ SOC Lead Notification"]
    end

    W10 --> WM
    UBU --> WM
    WM --> WH --> CHK --> TI --> LLM --> GATE
    GATE -->|"Yes"| AR --> HITL
    GATE -->|"No"| HITL
    HITL --> HIVE
```

---

## 7. Safe Simulation & Test Verification Plan

Validate `PB-07-INSIDER` safely using temporary test accounts that are immediately deleted:

1. **Test Case 1 — Safe Linux Account & Group Manipulation (Rules `100156` & `100157`):**
   * **Action (Ubuntu Server):** Create a harmless test user, add it to `sudo`, then immediately remove it:
```bash
sudo useradd -M soc_test_insider
sudo usermod -aG sudo soc_test_insider
sudo gpasswd -d soc_test_insider sudo
sudo userdel soc_test_insider
```
   * **Expected Result:** Wazuh fires `100156` and `100157` -> n8n extracts `actor_user` and `target_user: soc_test_insider` -> Ollama returns valid JSON with `"requires_human_approval": true` -> Telegram sends a confidential HITL prompt and TheHive logs a restricted Case.
2. **Test Case 2 — Safe Windows Local User Simulation (Rule `100156`):**
   * **Action (Windows 10 Admin PowerShell):** Create and immediately remove a disabled dummy account (`New-LocalUser -Name "soc_test_user" -NoPassword -Disabled`, followed by `Remove-LocalUser -Name "soc_test_user"`).
   * **Expected Result:** Wazuh captures the account creation event, n8n routes through `PB-07`, and TheHive creates a tracking Case without disrupting any real user accounts.