
# Module 06: Endpoint Process & Execution Threat Detection (`WIN-DC01`)

## 1. Executive Summary

This module demonstrates end-to-end endpoint threat detection, SPL hunting, alert engineering, and incident triage on a Windows Server Domain Controller (`WIN-DC01`) integrated with an Ubuntu-hosted **Splunk Enterprise SIEM**.

Using **Microsoft Sysmon (Event ID 1: Process Create)**, a controlled security simulation combining host and domain reconnaissance, Base64-encoded PowerShell execution, and shell-to-shell process chaining was performed on `WIN-DC01`.

Three progressive Splunk Processing Language (SPL) queries were used to establish a parent-child process baseline, identify obfuscated command-line indicators, and reconstruct the execution timeline.

The resulting detection logic was converted into a scheduled high-severity Splunk detection rule (`SOC-WIN-002`), validated against synchronised scheduler intervals, and documented through a SOC Operational Triad and Incident Response / Blast Radius assessment.

## 2. Lab Architecture & Telemetry Baseline

**Lab Environment:**

- **Monitored Endpoint:** `WIN-DC01` (Windows Server / Domain Controller)
- **Endpoint Telemetry Agent:** Microsoft Sysmon (Event ID 1: Process Create) and Splunk Universal Forwarder
- **SIEM Platform:** Splunk Enterprise on Ubuntu Server
- **Timezone:** `Africa/Johannesburg` (SAST / UTC+2)
- **Telemetry Pipeline:** `WIN-DC01` Sysmon Operational Log → Splunk Universal Forwarder → Splunk Indexer

Prior to executing the simulated security activities, the baseline system state, clock synchronisation, and active Sysmon logging were verified on `WIN-DC01`.

<img src="images/image1A.png" alt="WIN-DC01 console displaying the current system time." width="750" />

> *Figure 1: WIN-DC01 console displaying the current system time prior to the controlled security simulation.*

<img src="images/image1b.png" alt="Windows Event Viewer displaying Sysmon operational logs." width="750" />

> *Figure 2: Windows Event Viewer confirming active Sysmon Operational logging on WIN-DC01.*

## 3. Controlled Threat Simulation (`WIN-DC01`)

To generate realistic endpoint execution artefacts without introducing external malware binaries, three sequential techniques were executed from an elevated session on `WIN-DC01`.

### 3.1 System & Active Directory Discovery

**MITRE ATT&CK Mapping:** `T1033`, `T1087.002`, `T1018`

The following commands were used to generate system and domain discovery activity:

```powershell
whoami /all
net user
nltest /dclist:
```

**Objective:**

Enumerates current token privileges, user accounts, and Domain Controller infrastructure. These activities represent common reconnaissance behaviour that may occur following initial access to a server.

### 3.2 Obfuscated PowerShell Execution

**MITRE ATT&CK Mapping:** `T1059.001`, `T1027`

The following command was used to generate a Base64-encoded PowerShell execution event:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand VwByAGkAdABlAC0ASABvAHMAdAAgACIAUwBpAG0AdQBsAGEAdABlAGQAIABTAG8AQwAgAFQAZQBzAHQAIgA=
```

**Objective:**

Demonstrates the use of an encoded PowerShell command-line argument. The Base64 payload decodes to:

`Write-Host "Simulated SOC Test"`

This provides a controlled example of command-line obfuscation for detection and investigation purposes.

### 3.3 Shell-to-Shell Process Chaining

**MITRE ATT&CK Mapping:** `T1059.003` → `T1059.001`

The following command generated a `cmd.exe` to `powershell.exe` parent-child process relationship:

```powershell
cmd.exe /c powershell.exe -Command "Get-Process | Select-Object -First 5"
```

**Objective:**

Generates an explicit parent-child process relationship to validate process-tree visibility and support subsequent SPL investigation.

<img src="images/image5.png" alt="Commands executed on WIN-DC01 during the controlled threat simulation." width="750" />

> *Figure 3: PowerShell and command-line activities executed on WIN-DC01 during the controlled security simulation.*

## 4. SPL Threat Hunting & Timeline Reconstruction

Three progressive SPL queries were used to investigate the Sysmon process creation telemetry collected from `WIN-DC01`.

### 4.1 Query 1: Parent-Child Process Baseline

The first query established routine process creation frequency on `WIN-DC01`. This provides a baseline for distinguishing normal administrative and service activity from potentially anomalous shell execution.

**Splunk SPL Query:**

```spl
index=* source="*Sysmon*" EventCode=1 host="WIN-DC01"
| stats count by ParentImage, Image
| sort - count
```

### 4.2 Query 2: Targeted Hunt for Encoded Commands & Discovery Utilities

The second query filtered Sysmon Event ID 1 telemetry for scripting interpreters invoking potentially obfuscated command-line arguments, as well as discovery utilities spawned by command shells.

**Splunk SPL Query:**

```spl
index=* source="*Sysmon*" EventCode=1 host="*WIN-DC01*"
| eval img=lower(Image), pimg=lower(ParentImage), cmd=lower(CommandLine)
| where (match(img, "\\\\(powershell|pwsh)\\.exe$") AND match(cmd, "(-enc|-encodedcommand|frombase64string|invoke-expression|\\biex\\b)"))
   OR (match(img, "\\\\(whoami|nltest|net|net1)\\.exe$") AND match(pimg, "\\\\(cmd|powershell|wscript)\\.exe$"))
| table _time, User, ParentImage, Image, CommandLine
| sort _time
```

### 4.3 Query 3: Chronological Execution Timeline

The third query pivoted on `ProcessId`, `ParentProcessId`, and `_time` across the involved binaries to reconstruct the sequence of execution.

**Splunk SPL Query:**

```spl
index=* source="*Sysmon*" EventCode=1 host="*WIN-DC01*" Image IN ("*\\cmd.exe", "*\\powershell.exe", "*\\whoami.exe", "*\\net.exe", "*\\net1.exe", "*\\nltest.exe")
| table _time, User, ProcessId, ParentProcessId, ParentImage, Image, CommandLine
| sort _time
```

**Investigation Results:**

The queries provided visibility into process relationships, suspicious command-line arguments, and the chronological execution sequence on `WIN-DC01`.

<img src="images/B.png" alt="Splunk SPL investigation results showing matched parent processes, child processes, command lines, and execution timeline." width="750" />

> *Figure 4: Splunk threat-hunting results displaying matched process relationships, command-line indicators, and the chronological execution timeline.*

## 5. Detection Engineering (`SOC-WIN-002`)

### 5.1 Correlation & Aggregation SPL

The hunting query was extended using aggregation by `host` and `User` so related indicators within the detection window could be consolidated into a single actionable result.

The query captures:

- First and last observed event timestamps.
- Parent process information.
- Spawned process information.
- Associated command-line arguments.
- Total matching event count.

**Splunk SPL Query:**

```spl
index=* source="*Sysmon*" EventCode=1 host="*WIN-DC01*"
| eval img=lower(Image), pimg=lower(ParentImage), cmd=lower(CommandLine)
| where (match(img, "\\\\(powershell|pwsh)\\.exe$") AND match(cmd, "(-enc|-encodedcommand|frombase64string|invoke-expression|\\biex\\b)"))
   OR (match(img, "\\\\(whoami|nltest|net|net1)\\.exe$") AND match(pimg, "\\\\(cmd|powershell|wscript)\\.exe$"))
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(ParentImage) as parent_processes values(Image) as spawned_processes values(CommandLine) as commands by host, User
| convert ctime(first_seen) ctime(last_seen)
```

<img src="images/6a.png" alt="Detection SPL query validated in Splunk Search before being saved as an alert." width="750" />

> *Figure 5: Detection SPL query validated in Splunk Search before being configured as the SOC-WIN-002 scheduled alert.*

### 5.2 Alert Rule Configuration

The validated detection query was saved as a scheduled Splunk alert.

**Alert Configuration:**

| Parameter | Configuration |
|---|---|
| **Alert Rule ID / Title** | `SOC-WIN-002: Suspicious PowerShell or Discovery Execution on Windows Server` |
| **Alert Type** | Scheduled |
| **Cron Schedule** | `*/5 * * * *` (Every 5 minutes) |
| **Search Lookback Window** | Last 15 minutes (`-15m@m` to `now`) |
| **Trigger Condition** | Number of Results `> 0` |
| **Severity** | `High` (Domain Controller asset criticality) |
| **Trigger Actions** | Add to Triggered Alerts |

<img src="images/6B.png" alt="Splunk alert configuration showing the cron schedule, lookback window, trigger threshold, and severity." width="750" />

> *Figure 6: SOC-WIN-002 alert configuration showing the scheduled execution frequency, search lookback window, trigger condition, and High severity.*

### 5.3 Engineering & Troubleshooting: Timezone and Scheduler Synchronisation

During validation, ad-hoc searches returned matching events while scheduled alert triggers experienced delays due to an operating system and user-interface timezone mismatch between the Ubuntu host and Splunk's background scheduler (`SavedSplunker`).

The issue was addressed by:

- Aligning the Ubuntu operating system timezone to `Africa/Johannesburg` using `timedatectl`.
- Matching the Splunk Web user profile timezone.
- Restarting `splunkd` to apply the changes.

Following these adjustments, the cron schedule was synchronised and `SOC-WIN-002` triggered reliably according to its configured schedule.

<img src="images/image7.png" alt="Splunk Activity Triggered Alerts page displaying SOC-WIN-002 firing on schedule." width="750" />

> *Figure 7: Splunk Activity → Triggered Alerts showing SOC-WIN-002 successfully firing according to its scheduled detection interval.*

## 6. SOC Operational Triad & Incident Response Report

### 6.1 Operational Triad Alignment

The detection and investigation workflow demonstrates the relationship between People, Process, and Technology within a Security Operations Centre (SOC).

- **People:** Tier 1/Tier 2 SOC Analyst triaged the triggered alert, decoded the Base64 command payload, verified the authorisation context with the lab/system owner, and documented blast-radius findings.
- **Process:** Followed structured incident triage: validate telemetry → inspect parent-child lineage → decode obfuscated arguments → scope affected hosts/accounts → classify and tune.
- **Technology:** `WIN-DC01` Sysmon (Event ID 1) provided granular process and command-line visibility. Splunk Enterprise executed the scheduled correlation rule (`SOC-WIN-002`) and surfaced the alert in the analyst queue.

### 6.2 SOC Incident Response & Blast Radius Report

The following report documents the investigation findings, affected assets, observed indicators, and final incident classification.

**Incident Details:**

| Field | Details |
|---|---|
| **Incident ID** | `INC-2026-WIN-002` |
| **Alert Rule Triggered** | `SOC-WIN-002: Suspicious PowerShell or Discovery Execution on Windows Server` |
| **Severity / Priority** | `High` (Tier 0 / Domain Controller Asset) |
| **Detection Timestamp** | December 13–14, 2026 (SAST / UTC+2) |
| **MITRE ATT&CK Mapping** | `T1059.001`, `T1059.003`, `T1027`, `T1033`, `T1087.002` |
| **Final Classification** | **True Positive — Authorised Security Testing (Purple-Team Lab Simulation)** |

#### 6.2.1 Incident Summary

Splunk detection rule `SOC-WIN-002` triggered after identifying a sequence of host and domain reconnaissance commands (`whoami /all`, `net user`, `nltest /dclist:`), a Base64-encoded PowerShell execution (`-EncodedCommand`), and a `cmd.exe` → `powershell.exe` child process spawn on `WIN-DC01`.

#### 6.2.2 Affected Assets, Accounts & Observed Artefacts

- **Affected Host(s):** `WIN-DC01` (Single Windows Server / Domain Controller).
- **User Account(s) Involved:** Elevated administrative session on `WIN-DC01` used to execute the simulation (`User` field captured in Sysmon Event ID 1).

**Processes & Command-Line Artefacts:**

- **Parent Shells:** `cmd.exe`, `powershell.exe`
- **Child Binaries:** `whoami.exe`, `net.exe`, `nltest.exe`, `powershell.exe`
- **Encoded Payload:**

  `VwByAGkAdABlAC0ASABvAHMAdAAgACIAUwBpAG0AdQBsAGEAdABlAGQAIABTAG8AQwAgAFQAZQBzAHQAIg=`

  Decoded result: `Write-Host "Simulated SOC Test"`

#### 6.2.3 Blast Radius & Scope Assessment

- **Host Containment Scope:** **Isolated to `WIN-DC01`.** No lateral movement indicators, remote service creation, or matching process executions appeared on other lab systems.
- **Account & Privilege Impact:** **No unauthorised credential access, account creation, or privilege modification observed.** `whoami /all` and `net user` performed read-only enumeration; no `net user /add` or group-membership changes occurred.
- **Payload & Persistence Impact:** **No persistence mechanisms or malicious payloads detected.** Base64 decoding confirmed benign console output (`Simulated SOC Test`), with no external C2 network connections, scheduled tasks, registry run-key modifications, or dropped files.
- **Operational Impact:** **None.** Domain Controller availability and services remained uninterrupted throughout the test window.

#### 6.2.4 Containment, Eradication & Detection Hardening Recommendations

**Containment & Eradication:**

No host isolation or credential reset was required, as all observed artefacts mapped directly to authorised detection-engineering validation.

**Detection & Hardening Recommendations:**

1. Maintain `-EncodedCommand` and `-ExecutionPolicy Bypass` alerts on `WIN-DC01` at **High** severity, as Domain Controllers rarely require Base64-encoded interactive PowerShell during routine administration.
2. Enable **PowerShell Script Block Logging (Event ID 4104)** alongside Sysmon Event ID 1 so multi-stage decoded script contents are captured automatically, including when nested inside functions.
3. Enforce consistent NTP and timezone configuration across all Windows endpoints and the Splunk indexer to prevent alert-window drift.

