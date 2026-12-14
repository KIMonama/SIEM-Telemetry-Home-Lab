# 🛡️ SIEM & Telemetry Home Lab

A multi-node **Security Operations Center (SOC) Home Lab** built to simulate Active Directory identity infrastructure, centralized log ingestion, custom SPL detection engineering, and structured incident response workflows.

---

## 🏗️ Lab Architecture & Telemetry Pipeline

* **Directory & Endpoint Layer:** `WIN-DC01` (Windows Server AD DS) and `WIN11-WKSTN01` (Windows 11 workstation with Sysmon) stream Windows Security and endpoint telemetry via Splunk Universal Forwarder over **TCP `9997`**.
* **SIEM Collection & Analysis Layer:** `UBUNTU-SIEM-01` (Hardened Ubuntu Server) runs the Splunk Enterprise Indexer and Search Head (`TCP 8000` Web UI) while ingesting local `/var/log/auth.log` authentication events.

### Core Lab Nodes

| Hostname | Operating System | Role | Telemetry / Services |
| :--- | :--- | :--- | :--- |
| **`UBUNTU-SIEM-01`** | Ubuntu Server | Central SIEM Indexer & Search Head | Splunk Enterprise (`TCP 8000` Web UI, `TCP 9997` Receiver), `/var/log/auth.log` |
| **`WIN-DC01`** | Windows Server | Active Directory Domain Controller & DNS | AD DS, Group Policy, Windows Security Event Logs (`4624`, `4625`, `4728`, `4768`) |
| **`WIN11-WKSTN01`** | Windows 11 | Domain-Joined Windows Endpoint | Sysmon (`SwiftOnSecurity` config), PowerShell Script Block Logging (`4104`) |

---

## 📂 Lab Modules & Documentation

Each phase of the lab is documented in its own dedicated module directory with configuration steps, SPL queries, and validation screenshots:

| Module | Title | Key Objectives & Deliverables | Status |
| :--- | :--- | :--- | :--- |
| **[Module 01](./01-ubuntu-splunk-hardening/README.md)** | **Ubuntu Server Hardening & Splunk SIEM Deployment** | OS hardening, LVM storage setup, firewall rules, and Splunk Enterprise installation (`TCP 9997` listener) | ✅ Complete |
| **[Module 02](./02-linux-auth-ingestion/README.md)** | **Local Linux Authentication Log Ingestion & Validation** | Onboarding `/var/log/auth.log` & `syslog`, validating sourcetypes, and detecting SSH brute-force attempts | ✅ Complete |
| **[Module 03](./03-windows-ad-domain-controller/README.md)** | **Windows Server & Active Directory Domain Controller Setup** | Provisioning `WIN-DC01`, configuring DNS/OUs, enabling Advanced Audit Policy, and joining endpoints | ✅ Complete |
| **[Module 04](./04-endpoint-telemetry-splunk/README.md)** | **Endpoint Telemetry Architecture & SIEM Integration** | Deploying Sysmon and Splunk Universal Forwarders across Windows hosts and verifying live event indexing | ✅ Complete |
| **[Module 05](./05-identity-and-authentication-threat-detection/README.md)** | **Identity & Authentication Threat Detection** | Detecting failed logons (`EventCode=4625`) and brute-force activity in Splunk with scheduled alerts mapped to MITRE ATT&CK (`T1110`) | ✅ Complete |
| **[Module 06](./06-Endpoint-Process-and-Execution-Threat-Detection/README.md)** | **Endpoint Process & Execution Threat Detection** | Hunting discovery, `-EncodedCommand` PowerShell, and `cmd.exe` -> `powershell.exe` chaining via Sysmon (`EventCode=1`), validating `SOC-WIN-002` alerts, and reporting blast radius | ✅ Complete |

---

## 🎯 Key SOC Competencies Demonstrated

* **SIEM Administration:** Indexer configuration, Universal Forwarder deployment, `inputs.conf` tuning, and index/sourcetype validation.
* **Log & Telemetry Analysis:** Windows Security Event IDs, Sysmon process/network telemetry, and Linux `auth.log` parsing.
* **Detection Engineering:** Threshold-based alerting, command-line obfuscation hunting, and MITRE ATT&CK technique mapping.
* **Incident Triage & Reporting:** Alert validation, false-positive tuning, IOC extraction, and structured incident documentation.

---

## 📬 Author
**Keamogetswe Monama** — *SOC Analyst & Information Security Specialist*  
[GitHub Profile](https://github.com/KIMonama) • [LinkedIn](https://www.linkedin.com/in/keamogetswe-monama)
