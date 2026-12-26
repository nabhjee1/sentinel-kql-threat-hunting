# Microsoft Sentinel Cloud SIEM & KQL Threat Hunting Lab

Cloud SIEM incident investigation & KQL threat hunting lab using Microsoft Sentinel and Defender EDR telemetry.

## Project Overview

This repository documents an end-to-end **SOC Tier-1 / Tier-2 incident investigation and threat hunt** conducted inside a **Microsoft Sentinel** cloud SIEM lab integrated with the **Microsoft Defender** portal (`security.microsoft.com`).

Starting from a single **Defense Evasion alert** (`NRT Security Event log cleared`), I used **Kusto Query Language (KQL)** to triage alerts, filter out false positives, identify a brute-force campaign, and pivot across endpoint telemetry (`CrowdStrikeDetections`) to reconstruct a multi-stage cyberattack kill chain—from **Patient Zero** to **lateral movement** and **data staging**.

---

## Lab Architecture

- **Resource Group:** `rg-sentinel-lab`
- **Log Analytics Workspace:** `law-sentinel-lab`
- **SIEM / XDR Portal:** Microsoft Sentinel unified in Microsoft Defender (`security.microsoft.com`)
- **Key Ingested Telemetry (28 tables):**
  - `SecurityEvent` (23,864 rows) — Windows Security Event Logs
  - `CrowdStrikeDetections` (54 rows) — Endpoint Detection & Response (EDR) alerts
  - `SecurityIncident` / `SecurityAlert` — Sentinel analytics rules & alerts
  - Cloud & Identity logs (`AzureActivity_CL`, `OfficeActivity_CL`, `AWSCloudTrail`, `OktaV2_CL`, `GCPAuditLogs`)

---

## Incident Summary (Case ID: 1)

| Field | Details |
| :--- | :--- |
| **Alert Name** | `NRT Security Event log cleared` |
| **Event ID** | Windows Event ID `1102` (*The audit log was cleared.*) |
| **Host** | `win11a.pkwork.onmicrosoft.com` |
| **Account** | `PKWORK\mirage` |
| **Timestamp (UTC)** | `Dec 25, 2026 9:16:14 PM` |
| **MITRE ATT&CK** | `T1070.001` — Indicator Removal: Clear Windows Event Logs |
| **Severity / Status** | Medium / Triaged & Escalated |

![Alert Details 1102](screenshots/Alert_details_1102.png)

---

## Investigation & KQL Threat Hunting

### 1. Discover Available Log Tables
```kql
search *
| summarize Count = count() by $table
| order by Count desc
```

### 2. Identify Brute-Force / Password Spraying (`Event ID 4625`)
Found **18,163 failed logons** targeting `SOC-FW-RDP` (`9,997` attempts on `\ADMINISTRATOR`) and `SHIR-Hive` (`1,988` on `\admin`, `1,740` on `\administrator`).

```kql
SecurityEvent
| where EventID == 4625
| summarize FailedCount = count() by Computer, Account, IpAddress
| order by FailedCount desc
| take 15
```

![Brute Force 4625](screenshots/Brute_force_4625_1.png)

### 3. False-Positive Triage (`Event ID 4698` — Scheduled Tasks)
Two scheduled task creations fired seconds before the log wipe. Parsing the XML inside `EventData` confirmed both were **benign built-in Windows Update tasks** (`UpdateOrchestrator`), not attacker persistence.

```kql
SecurityEvent
| where EventID == 4698
| parse EventData with * '<Data Name="TaskName">' TaskName '</Data>' *
| parse EventData with * '<Data Name="SubjectUserName">' SubjectUserName '</Data>' *
| project TimeGenerated, Computer, SubjectUserName, TaskName
```

- `VictimPc.Contoso.Azure` (`VICTIMPC$`): `\Microsoft\Windows\UpdateOrchestrator\Universal Orchestrator Start`
- `SOC-FW-RDP` (`SOC-FW-RDP$`): `\Microsoft\Windows\UpdateOrchestrator\AC Power Download`

![False Positive 4698](screenshots/False_positive_4698.png)

### 4. Reconstruct the Full Kill Chain (`CrowdStrikeDetections`)
Because `win11a` only retained 1 event (`1102`) in `SecurityEvent`, I pivoted to **CrowdStrike EDR telemetry**:

```kql
CrowdStrikeDetections
| take 10
```

| Timestamp (Jun 2, 2026) | Host (`Local IP`) | User | MITRE Tactic (`ID`) | Command / Action | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **10:46:27 AM** | `win11a` (`10.0.1.50`) | `mirage` | Execution (`T1204.002`) | `C:\Users\mirage\Downloads\report.exe` | Detected (Critical) |
| **10:51:42 AM** | `win11a` (`10.0.1.50`) | `mirage` | Credential Access (`T1003.001`) | `rundll32.exe comsvcs.dll MiniDump` | True Positive (Critical) |
| **11:18:42 AM** | `win11a` (`10.0.1.50`) | `mirage` | Command & Control (`T1071.001`) | `report.exe --connect update-service-cdn.xyz` (`192.0.2.100:443`) | True Positive (Critical) |
| **1:43:12 PM** | `win11a` (`10.0.1.50`) | `mirage` | Credential Access (`T1003`) | `rundll32.exe comsvcs.dll MiniDump` | True Positive (Critical) |
| **1:44:24 PM** | `srv-file01` (`10.0.0.20`) | `jliu` | Credential Access (`T1003`) | `rundll32.exe comsvcs.dll MiniDump` | **Killed Process** (Critical) |
| **1:45:36 PM** | `it-ws01` (`10.0.1.53`) | `jliu` | Execution (`T1059`) | `C:\Users\jliu\Downloads\report.exe` | Detected (Critical) |
| **1:46:48 PM** | `it-ws01` (`10.0.1.53`) | `jliu` | Collection (`T1005`) | `xcopy "C:\Users\*\Documents\*.docx" C:\Temp\staging` | **Killed Process** (Medium) |
| **1:48:00 PM** | `it-ws01` (`10.0.1.53`) | `jliu` | Collection (`T1005`) | `xcopy "C:\Users\*\Documents\*.docx" C:\Temp\staging` | Detected (Medium) |

![CrowdStrike_Detection_Results](Query_Results_CSV/Crowdstrike_Detections_Results.png)
---

## Remediation & Hardening Recommendations

1. **Containment:** Isolate `win11a`, `srv-file01`, and `it-ws01` from the corporate network.
2. **Identity Reset:** Force password resets and revoke active session tokens for `mirage` and `jliu`.
3. **Network Blocking:** Block outbound traffic to `update-service-cdn.xyz` and `192.0.2.100`.
4. **Prevent LSASS Dumping:** Enable **Windows Defender Credential Guard** / **LSA Protection** to block `comsvcs.dll MiniDump`.
5. **Brute-Force Defense:** Restrict exposed RDP (`SOC-FW-RDP`), enforce MFA, and configure account lockout policies.
