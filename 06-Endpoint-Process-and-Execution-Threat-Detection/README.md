
# Module 06: Endpoint Process & Execution Threat Detection (`WIN-DC01`)

## 1. Executive Summary

This module documents end-to-end endpoint process monitoring, SPL threat hunting, scheduled detection engineering, and incident triage on a Windows Server Domain Controller (`WIN-DC01`) forwarding telemetry to an Ubuntu-hosted **Splunk Enterprise SIEM**.

Using **Microsoft Sysmon (Event ID 1: Process Create)**, a controlled post-exploitation simulation combining host/domain discovery, Base64-encoded PowerShell execution, and shell-to-shell process chaining was performed on `WIN-DC01`.

Three progressive Splunk Processing Language (SPL) queries were executed to establish a parent-child process baseline, isolate obfuscated command-line flags, and reconstruct a chronological execution timeline.

The hunt logic was converted into a scheduled high-severity Splunk alert (`SOC-WIN-002`), validated against time-synchronised scheduler runs, and documented through a formal SOC Operational Triad and Incident Response / Blast Radius assessment.

## 2. Step 1: Verify Sysmon Event ID 1 Logging & Baseline on `WIN-DC01`

**Lab Environment:**

- **Monitored Endpoint:** `WIN-DC01` (Windows Server / Domain Controller)
- **Endpoint Telemetry Agent:** Microsoft Sysmon (Event ID 1: Process Create) and Splunk Universal Forwarder
- **SIEM Platform:** Splunk Enterprise on Ubuntu Server (timezone synchronised to `Africa/Johannesburg`, SAST / UTC+2)
- **Telemetry Pipeline:** `WIN-DC01` Sysmon Operational Log → Splunk Universal Forwarder → Splunk Indexer

Before executing the simulated security activities, baseline system state, local system clock accuracy, and active `Microsoft-Windows-Sysmon/Operational` logging (Event ID 1) were verified on `WIN-DC01`.

**PowerShell Verification:**

```powershell
Get-Service -Name *Sysmon*
```

<img src="images/image1A.png" alt="Clean WIN-DC01 console showing current time and baseline readiness." width="750" />

> *Figure 1: WIN-DC01 console displaying the current system time and baseline readiness before the controlled security simulation.*

<img src="images/image1B.png" alt="Event Viewer on WIN-DC01 showing active Sysmon Event ID 1 Operational logs." width="750" />

> *Figure 2: Windows Event Viewer confirming active Sysmon Event ID 1 process creation logging on WIN-DC01.*

## 3. Step 2: Controlled Threat Simulation on `WIN-DC01`

To generate realistic endpoint process-creation artefacts without introducing third-party malware binaries, three sequential techniques were executed from an elevated prompt on `WIN-DC01`.

### 3.1 System & Active Directory Discovery

**MITRE ATT&CK Mapping:** `T1033`, `T1087.002`, `T1018`

The following commands were used to generate system and domain discovery activity:

```powershell
whoami /all
net user
nltest /dclist:
```

**Objective:**

Enumerates current token privileges, local/domain user accounts, and Domain Controller infrastructure. These activities represent common initial reconnaissance actions following server access.

### 3.2 Obfuscated PowerShell Execution

**MITRE ATT&CK Mapping:** `T1059.001`, `T1027`

The following command was used to generate a Base64-encoded PowerShell execution event:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAAgACIAUwBpAG0AdQBsAGEAdABlAGQAIABTAG8AQwAgAFQAZQBzAHQAIgA=
```

**Objective:**

Bypasses local script execution policy and passes a Base64-encoded payload (`Write-Host "Simulated SOC Test"`) to simulate command-line obfuscation.

### 3.3 Shell-to-Shell Process Chaining

**MITRE ATT&CK Mapping:** `T1059.003` → `T1059.001`

The following command generated a `cmd.exe` → `powershell.exe` parent-child process relationship:

```powershell
cmd.exe /c powershell.exe -Command "Get-Process | Select-Object -First 5"
```

**Objective:**

Generates an explicit parent-child process relationship to validate process-tree tracking and visibility.

<img src="images/image2.png" alt="Elevated terminal on WIN-DC01 showing the executed discovery, encoded PowerShell, and process-chaining commands." width="750" />

> *Figure 3: Elevated terminal on WIN-DC01 displaying the commands executed during the controlled threat simulation.*

## 4. SPL Threat Hunting & Timeline Reconstruction

### 4.1 Step 3: SPL Query 1 — Parent-Child Process Baseline

Established baseline process execution counts on `WIN-DC01` to distinguish routine Windows background services from interactive shell and discovery binaries (`cmd.exe`, `powershell.exe`, `whoami.exe`, `net.exe`, `nltest.exe`).

**Splunk SPL Query:**

```spl
index=* source="*Sysmon*" EventCode=1 host="WIN-DC01"
| stats count by ParentImage, Image
| sort - count
```

<img src="images/image3.png" alt="Splunk Search results showing the ParentImage and Image execution baseline on WIN-DC01." width="750" />

> *Figure 4: Splunk search results showing the parent and child process execution baseline on WIN-DC01.*

### 4.2 Step 4: SPL Query 2 — Hunt Encoded Commands & Discovery Spawns

Filtered Event ID 1 telemetry for scripting interpreters invoking potentially obfuscated flags (`-enc`, `-EncodedCommand`, `FromBase64String`, `Invoke-Expression`, `iex`) or reconnaissance utilities (`whoami.exe`, `nltest.exe`, `net.exe`, `net1.exe`) spawned by command shells.

**Splunk SPL Query:**

```spl
index=* source="*Sysmon*" EventCode=1 host="WIN-DC01"
(
  (Image IN ("*\\powershell.exe", "*\\pwsh.exe", "*\\cmd.exe", "*\\wscript.exe", "*\\cscript.exe") AND CommandLine IN ("*-enc*", "*-EncodedCommand*", "*FromBase64String*", "*Invoke-Expression*", "*iex*"))
  OR
  (Image IN ("*\\whoami.exe", "*\\nltest.exe", "*\\net.exe", "*\\net1.exe") AND ParentImage IN ("*\\cmd.exe", "*\\powershell.exe", "*\\wscript.exe"))
)
| table _time, User, ParentImage, Image, CommandLine
| sort _time
```

<img src="images/image4.png" alt="Splunk hunt results isolating matched events with timestamps, users, parent processes, process images, and encoded command-line arguments." width="750" />

> *Figure 5: Splunk targeted hunting results highlighting matched process executions, parent-child relationships, and the Base64 encoded PowerShell command.*

### 4.3 Step 5: SPL Query 3 — Chronological Timeline Reconstruction

Pivoted across involved binaries on `WIN-DC01` using `ProcessId`, `ParentProcessId`, and `_time` to reconstruct the sequence of process creations from start to finish.

**Splunk SPL Query:**

```spl
index=* source="*Sysmon*" EventCode=1 host="WIN-DC01" Image IN ("*\\cmd.exe", "*\\powershell.exe", "*\\whoami.exe", "*\\net.exe", "*\\net1.exe", "*\\nltest.exe")
| table _time, User, ProcessId, ParentProcessId, ParentImage, Image, CommandLine
| sort _time
```

<img src="images/image5A.png" alt="Commands executed on WIN-DC01 during timeline validation." width="750" />

> *Figure 6: Commands executed on WIN-DC01 during timeline validation.*

<img src="images/imag5B.png" alt="Chronological SPL investigation results reconstructing parent-child execution order." width="750" />

> *Figure 7: Chronological Splunk investigation results reconstructing the parent-child process execution sequence.*

## 5. Detection Engineering & Alert Validation (`SOC-WIN-002`)

### 5.1 Step 6: Detection Correlation SPL & Scheduled Alert Rule

The hunting logic was upgraded with case-insensitive regex matching and aggregation by `host` and `User`. This consolidates related indicators within a detection window into a single alert containing `first_seen`, `last_seen`, parent processes, spawned processes, and full command lines.

**Splunk SPL Query:**

```spl
index=* source="*Sysmon*" EventCode=1 host="*WIN-DC01*"
| eval img=lower(Image), pimg=lower(ParentImage), cmd=lower(CommandLine)
| where (match(img, "\\\\(powershell|pwsh)\\.exe$") AND match(cmd, "(-enc|-encodedcommand|frombase64string|invoke-expression|\\biex\\b)"))
   OR (match(img, "\\\\(whoami|nltest|net|net1)\\.exe$") AND match(pimg, "\\\\(cmd|powershell|wscript)\\.exe$"))
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(ParentImage) as parent_processes values(Image) as spawned_processes values(CommandLine) as commands by host, User
| convert ctime(first_seen) ctime(last_seen)
```

<img src="images/image6A.png" alt="Detection SPL query validated in Splunk Search prior to saving as a scheduled alert." width="750" />

> *Figure 8: Detection correlation SPL query validated in Splunk Search before being saved as the SOC-WIN-002 scheduled alert.*

### 5.2 Alert Rule Parameters

The validated detection query was saved as a scheduled Splunk alert.

| Parameter | Value |
|---|---|
| **Alert Rule ID / Title** | `SOC-WIN-002: Suspicious PowerShell or Discovery Execution on Windows Server` |
| **Alert Type** | Scheduled |
| **Cron Schedule** | `*/5 * * * *` — every 5 minutes |
| **Search Lookback Window** | Last 15 minutes (`-15m@m` to `now`) |
| **Trigger Condition** | Number of Results `> 0` |
| **Severity** | `High` (elevated asset criticality: Domain Controller) |
| **Trigger Actions** | Add to Triggered Alerts |

<img src="images/image6B.png" alt="Alert rule configuration modal showing alert title, cron schedule, lookback window, trigger condition, and High severity." width="750" />

> *Figure 9: SOC-WIN-002 alert configuration showing the alert title, cron schedule, search lookback window, trigger condition, and High severity.*

### 5.3 Step 7: Confirm Alert Firing in Triggered Alerts

During validation, ad-hoc searches returned matching events while scheduled triggers initially lagged due to an operating system and user-interface timezone offset between the Ubuntu Splunk host and Splunk's background scheduler (`SavedSplunker`).

The issue was addressed by:

- Aligning the Ubuntu operating system timezone to `Africa/Johannesburg` using `timedatectl`.
- Setting the Splunk Web user profile timezone to match.
- Restarting `splunkd` to apply the changes.

Following these adjustments, the cron schedule was synchronised. Re-running the test commands on `WIN-DC01` confirmed that `SOC-WIN-002` fired reliably on schedule under **Activity → Triggered Alerts**.

<img src="images/image7.png" alt="Splunk Activity Triggered Alerts showing SOC-WIN-002 firing on schedule." width="750" />

> *Figure 10: Splunk Activity → Triggered Alerts showing SOC-WIN-002 successfully firing according to its scheduled detection interval.*

## 6. SOC Operational Triad & Incident Response Report

### 6.1 SOC Operational Triad

The detection and investigation workflow demonstrates the relationship between People, Process, and Technology within a Security Operations Centre (SOC).

- **People:** SOC Analyst triaged the triggered alert, decoded the Base64 command payload, confirmed authorisation context with the system/lab owner, and documented blast-radius findings.
- **Process:** Followed structured incident triage: validate telemetry → inspect parent-child process lineage → decode obfuscated arguments → scope affected hosts and accounts → classify and tune.
- **Technology:** `WIN-DC01` Sysmon (Event ID 1) captured granular process creation and command-line telemetry. Splunk Enterprise executed scheduled correlation (`SOC-WIN-002`) and surfaced the alert in Triggered Alerts.

### 6.2 SOC Incident Response & Blast Radius Report

The following report documents the investigation findings, affected assets, observed indicators, and final incident classification.

**Incident Details:**

| Field | Details |
|---|---|
| **Incident ID** | `INC-2026-WIN-002` |
| **Alert Rule Triggered** | `SOC-WIN-002: Suspicious PowerShell or Discovery Execution on Windows Server` |
| **Severity / Priority** | `High` (Tier 0 / Domain Controller Asset) |
| **MITRE ATT&CK Mapping** | `T1059.001` (PowerShell), `T1059.003` (Windows Command Shell), `T1027` (Obfuscated Files or Information), `T1033` (System Owner/User Discovery), `T1087.002` (Domain Account Discovery) |
| **Final Classification** | **True Positive — Authorised Security Testing (Purple-Team Lab Simulation)** |

#### 6.2.1 What Happened (Incident Summary)

`SOC-WIN-002` fired on schedule after detecting reconnaissance commands (`whoami /all`, `net user`, `nltest /dclist:`), a Base64-encoded PowerShell execution (`-EncodedCommand`), and a `cmd.exe` → `powershell.exe` child process spawn on `WIN-DC01`.

#### 6.2.2 Who & What Was Involved

- **Affected Host(s):** `WIN-DC01` (Single Windows Server / Domain Controller).
- **User Account(s) Involved:** Elevated administrative session on `WIN-DC01` used to run the simulation (`User` field captured in Sysmon Event ID 1).

**Processes & Command-Line Artefacts:**

- **Parent Shells:** `cmd.exe`, `powershell.exe`
- **Child Binaries:** `whoami.exe`, `net.exe`, `nltest.exe`, `powershell.exe`
- **Encoded Payload:**

  `VwByAGkAdABlAC0ASABvAHMAdAAgACIAUwBpAG0AdQBsAGEAdABlAGQAIABTAG8AQwAgAFQAZQBzAHQAIgA=`

  **Decoded Result:** `Write-Host "Simulated SOC Test"`

#### 6.2.3 Blast Radius & Scope Assessment

- **Host Scope:** **Contained to `WIN-DC01` only.** No lateral movement indicators, remote service creation, or matching process executions appeared on other lab hosts.
- **Account & Privilege Impact:** **No unauthorised account creation, group changes, or privilege escalation observed.** `whoami /all` and `net user` performed read-only enumeration.
- **Payload & Persistence Impact:** **No persistence mechanisms or malicious payloads were dropped.** Decoded output was strictly benign (`Simulated SOC Test`), with no external C2 connections, scheduled tasks, registry run-key edits, or dropped binaries.
- **Operational Impact:** **None.** Domain Controller availability and services remained uninterrupted throughout testing.

#### 6.2.4 Containment, Eradication & Detection Tuning Recommendations

**Containment & Eradication:**

No host isolation or credential reset was needed, as all artefacts mapped directly to authorised detection validation.

**Tuning & Hardening:**

1. Keep `-EncodedCommand` and `-ExecutionPolicy Bypass` detections on `WIN-DC01` at **High** severity due to the criticality of a Domain Controller.
2. Enable **PowerShell Script Block Logging (Event ID 4104)** alongside Sysmon Event ID 1 so multi-stage decoded script blocks are recorded automatically.
3. Maintain synchronised NTP and timezone settings across all Windows endpoints and the Splunk indexer to prevent alert-window drift.


