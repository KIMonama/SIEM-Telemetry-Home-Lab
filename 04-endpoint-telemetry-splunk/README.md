
# Module 4: Endpoint Telemetry Architecture & SIEM Integration

## 1. Executive Summary

This section documents the deployment and integration of endpoint security monitoring across the target domain infrastructure. To stream telemetry to the central Ubuntu SIEM (`192.168.168.115`), Microsoft Sysmon and the Splunk Universal Forwarder were deployed on both endpoints:

- **Domain Controller:** `WIN-DC01` (`192.168.168.50`)
- **Client Workstation:** `WIN11-WKSTN01` (Domain-joined)

Since the installation steps, agent deployment, and log forwarding configurations are identical across both Windows nodes, a consolidated installation workflow is documented below.

## 2. Windows 11 Active Directory Onboarding

Prior to agent deployment, the Windows 11 client was joined to the enterprise domain managed by `WIN-DC01`.

**Key Steps:**

- Configured Network Adapter DNS settings on `WIN11-WKSTN01` to point to `192.168.168.50`.

<img src="images/image1.png" alt="Windows 11 Domain Join Confirmation / System Properties showing active domain membership." width="750" />

> *Figure 1: Windows 11 Domain Join Confirmation / System Properties showing active domain membership.*

- Verified Active Directory domain reachability via network ping and name resolution tests.
- Authenticated against domain credentials and successfully joined the workstation to the domain.

<img src="images/image2.jpeg" alt="Authenticated against domain credentials and successfully joined the workstation to the domain." width="750" />

> *Figure 2: Successful authentication against domain credentials and workstation domain join.*

## 3. Telemetry Agent & Forwarder Installation

The deployment requires two main software components on each Windows host:

- **System Monitor (Sysmon):** Captures high-fidelity kernel-level security events (Process Creation ID 1, Network Connections ID 3, etc.) using SwiftOnSecurity rules.
- **Splunk Universal Forwarder:** Streams local event logs securely over TCP port `9997` to the Ubuntu SIEM.

**Note on Lab Scope:** Because the agent installation and configuration steps are identical for both `WIN-DC01` and `WIN11-WKSTN01`, the execution proof below captures the single unified installation workflow applied to both systems.

### 3.1 Installation & Service Verification

Following the manual installation of Sysmon and the Universal Forwarder, service execution was confirmed using PowerShell on each target host:

**PowerShell**

```powershell
Get-Service -Name "Sysmon*", "SplunkForwarder"
```

<img src="images/image3.png" alt="PowerShell terminal output displaying both Sysmon and SplunkForwarder services in a Running status." width="750" />

> *Figure 3: PowerShell terminal output displaying both Sysmon and SplunkForwarder services in a Running status.*

## 4. Forwarder & Ingestion Configuration

### 4.1 Log Collection Configuration (`inputs.conf`)

To ensure that Windows Security logs and Sysmon operational logs are forwarded to the dedicated SIEM index, an `inputs.conf` file was deployed on each endpoint at:

`C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf`

**Configuration:**

```ini
[WinEventLog://Security]
disabled = 0
start_from = oldest
interval = 5
index = endpoint
sourcetype = XmlWinEventLog

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
start_from = oldest
interval = 5
index = endpoint
sourcetype = xmlwineventlog
```

<img src="images/image4.png" alt="Verified inputs.conf configuration file in Windows Explorer." width="750" />

> *Figure 4: Verified inputs.conf configuration file in Windows Explorer.*

### 4.2 Network & Indexer Connectivity (`outputs.conf`)

The Universal Forwarder was targeted to stream encrypted data streams directly to the Ubuntu SIEM receiver:

- **SIEM Listener:** `192.168.168.115`
- **Port:** `9997`

**File path:**

`C:\Program Files\SplunkUniversalForwarder\etc\system\local\outputs.conf`

<img src="images/image5.png" alt="Network and indexer connectivity configuration showing the Ubuntu SIEM receiving address and forwarding port." width="750" />

> *Figure 5: Network configuration showing the configured Ubuntu SIEM receiving address and forwarding port.*

## 5. Network Protocol & Pipeline Resilience

### Fault Tolerance & Store-and-Forward Mechanisms

To maintain data integrity during network degradation or SIEM outages, the architecture leverages Splunk's native persistent queuing mechanism:

- **Local Kernel Logging:** In the event the Ubuntu SIEM (`192.168.168.115`) is offline or unreachable, Sysmon writes events without interruption to local Windows `.evtx` log channels.
- **Persistent Disk Buffering:** The Universal Forwarder buffers un-forwarded log events into a local disk queue.
- **Automatic Recovery:** When network connectivity to port `9997` is restored, the Universal Forwarder automatically flushes the local buffer and backfills historical events into the SIEM index with original event timestamps preserved.

## 6. SIEM Ingestion Verification & Telemetry Validation

### 6.1 Receiver Port & Index Configuration

On the Ubuntu SIEM (`192.168.168.115`), incoming data processing was configured:

- Opened TCP receiving listener on port `9997` (Settings → Forwarding and receiving).
- Created custom target index: `endpoint`.

### 6.2 Data Stream Validation

Verification was performed in Splunk Web ([http://192.168.168.115:8000](http://192.168.168.115:8000)) by executing an SPL search across the target index to confirm log arrival from both hosts:

**Splunk SPL**

```spl
index=* (host="WIN-DC01*" OR host="WIN11*")
```

**Results**

Live telemetry feeds were successfully verified, displaying structured Sysmon events from both `WIN-DC01` and `WIN11-WKSTN01`.

<img src="images/image6.png" alt="Splunk Web Search interface showing live streaming logs in index=endpoint from both endpoint hosts." width="750" />

> *Figure 6: Splunk Web Search interface showing live streaming logs in index=endpoint from both endpoint hosts.*
