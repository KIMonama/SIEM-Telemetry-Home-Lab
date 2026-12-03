
# Module 2: Local Linux Authentication Log Ingestion & Validation

## 1. Objective

Establish host-level security monitoring on the local Splunk Enterprise Ubuntu server (`192.168.168.115`) by ingesting system authentication telemetry (`/var/log/auth.log`). This enables the detection of unauthorized access attempts, SSH login sessions, and privilege escalation anomalies.

## 2. Technical Configurations & Data Input Setup

To capture authentication events directly from the host operating system, a local file monitoring input was configured in Splunk Enterprise.

### 2.1 Ingestion Parameters

| Parameter | Configuration Value | Description |
| :--- | :--- | :--- |
| Source Path | `/var/log/auth.log` | Local Linux authentication log file |
| Target Index | `main` | Primary ingestion index for host telemetry |
| Assigned Sourcetype | `syslog` | Standard Syslog data processing format |
| Target Host | `ubuntu-server` | Hostname of the local Splunk instance |

<img src="images/image1.png" alt="Active monitoring rule" width="750" />

> *Active monitoring rule configured for `/var/log/auth.log` with sourcetype `syslog` and index `main`.*

## 3. Host Service & Verification Commands

Prior to log ingestion verification, host-level service health, port availability, and network access rules were confirmed via the Linux terminal:

### 3.1 Management & Initialization Commands

- **Start Splunk Service:**

```bash
sudo /opt/splunk/bin/splunk start --run-as-root
```

- **Verify Listening Socket (Web UI Port 8000):**

```bash
sudo ss -tulpn | grep 8000
```

- **Configure Firewall Rule (Allow Splunk Web Access):**

```bash
sudo ufw allow 8000/tcp
```

## 4. Telemetry Ingestion & Threat Validation

### 4.1 Baseline Log Ingestion Verification

To confirm that normal authentication events were successfully parsed and indexed, the following SPL query was executed in Splunk Web ([http://192.168.168.115:8000](http://192.168.168.115:8000)):

**Splunk SPL**

```spl
index=main sourcetype=syslog
```
img src="images/image2.png" alt="PL search results displaying live `/var/log/auth.log` events" width="750" />

> *SPL search results displaying live `/var/log/auth.log` events (SSH, cron, and sudo sessions) indexed in real-time.*

### 4.2 Security Simulation: Authentication Failure Testing

To test threat detection capabilities, controlled authentication and privilege escalation failures were simulated directly on the host terminal:

- Executed invalid sudo commands and simulated incorrect password entries to generate security exception logs.

<img src="images/image3.png" alt="Host terminal output showing generated sudo password failures and unknown user validation errors" width="750" />

> *Host terminal output showing generated sudo password failures and unknown user validation errors.*

### 4.3 Target Threat Detection Query

To capture and isolate the simulated security events from the log stream, a targeted SPL query was executed:

**Splunk SPL**

```spl
index=main sourcetype=syslog "authentication failure" OR "INCORRECT PASSWORD" OR "failed"
```
<img src="images/image4.png" alt="Splunk search results successfully capturing the simulated incorrect password attempts and pam_unix authentication failures" width="750" />

> *Splunk search results successfully capturing the simulated incorrect password attempts and pam_unix authentication failures.*

