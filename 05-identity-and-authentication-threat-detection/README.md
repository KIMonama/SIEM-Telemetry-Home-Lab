
# Part 1: Failed Logon Detection & Alerting (`EventCode=4625`)

## 1. Overview & Lab Context

This section documents the detection and alerting of failed Windows authentication attempts using Splunk Enterprise. The objective is to generate Windows Security Event ID `4625`, ingest the events into the SIEM, validate the telemetry using SPL queries, and configure an alert to identify repeated failed logon attempts.

**Lab Environment:**

- **Monitored Endpoint:** `WinDC01` (Windows Server Active Directory Domain Controller)
- **SIEM Server:** Ubuntu Splunk Enterprise (`192.168.10.18`)
- **Forwarding Port:** TCP `9997`
- **Splunk Web:** `http://192.168.10.18:8000`
- **Target Event:** Windows Security Event ID `4625` (*An account failed to log on*)

## 2. Failed Logon Event Generation

To test the detection workflow, failed authentication attempts were generated on `WinDC01`. The Windows Security audit logs capture these attempts as Event ID `4625`.

**Execution Workflow:**

1. Connected to `WinDC01` and opened PowerShell or Command Prompt.
2. Generated failed logon attempts using invalid credentials.
3. Confirmed that the `SplunkForwarder` service was running and configured to forward Windows Security events to the Ubuntu SIEM at `192.168.10.18:9997`.

**Evidence Note:** No separate PowerShell screenshot was captured during event generation. This step is documented through the resulting Event ID `4625` records visible in Splunk, as demonstrated in the following search results.

## 3. Splunk Search & Event Validation

### 3.1 Detailed Failed Logon Event Analysis

The first SPL query was executed in Splunk Web using the **Last 15 minutes** time range. The purpose was to retrieve individual failed authentication events and inspect their associated attributes.

**Splunk SPL Query:**

```spl
index=* EventCode=4625
| table _time, host, Account_Name, Failure_Reason, Status, SubStatus, Source_Network_Address
```

**Results:**

The search returned Windows Event ID `4625` records originating from `WinDC01`. The table displayed relevant authentication attributes, including the target account, failure reason, status and substatus codes, and source network address.

<img src="images/image1.png" alt="Splunk search results displaying individual Windows Event ID 4625 failed logon records." width="750" />

> *Figure 1: Splunk search results displaying Windows Event ID 4625 records from WinDC01, including account names, failure reasons, status codes, and source network addresses.*

### 3.2 Failed Logon Count Aggregation

A second SPL query was used to aggregate failed authentication events by host, account, failure reason, and source network address.

**Splunk SPL Query:**

```spl
index=* EventCode=4625
| stats count by host, Account_Name, Failure_Reason, Source_Network_Address
```

**Results:**

The aggregation summarised the number of failed logon attempts across the monitored host. This provides a consolidated view of authentication failures and helps identify repeated attempts associated with particular accounts or source addresses.

<img src="images/image2.png" alt="Splunk statistics table showing failed logon counts grouped by host, account, failure reason, and source network address." width="750" />

> *Figure 2: Aggregated failed logon statistics grouped by host, account name, failure reason, and source network address, highlighting repeated authentication failures.*

## 4. Failed Logon Alert Configuration

After validating the incoming Event ID `4625` records, a scheduled alert was configured in Splunk to identify repeated failed authentication attempts.

The alert was created from the failed logon search using **Save As → Alert** in Splunk Web.

**Alert Configuration:**

- **Alert Title:** `Windows Failed Logon Spike (4625)`
- **Alert Type:** Scheduled
- **Execution Frequency:** Periodic schedule (15 minutes)
- **Search Time Range:** Matching lookback window (e.g. last 5 or 15 minutes)
- **Trigger Condition:** Number of results greater than the configured threshold (e.g. more than 2 failed events).
- **Trigger Action:** List in Triggered Alerts.

The configured threshold determines when the alert is triggered based on the number of matching failed logon events.

<img src="images/image3.png" alt="Splunk alert configuration page showing the failed logon detection alert settings." width="750" />

> *Figure 3: Splunk alert configuration for detecting repeated Windows Event ID 4625 failed logon attempts on WinDC01, including the alert schedule, trigger condition, and notification action.*

## 5. Remedial Actions & Incident Response

When a failed logon spike or alert is detected against `WinDC01` or another monitored endpoint, the following investigation and response actions should be considered:

1. **Triage Source & Target Account:** Review `Source_Network_Address`, `Account_Name`, `Status`, and `SubStatus` in Splunk to distinguish legitimate user errors or expired passwords from potentially malicious authentication activity.

2. **Contain Suspicious Sources:** If an unauthorised internal host or external IP address is responsible for repeated failed attempts, investigate the source and apply appropriate containment measures, such as isolating the affected endpoint or restricting the source at the relevant network boundary.

3. **Protect Privileged & Service Accounts:** Determine whether privileged accounts, such as `Administrator`, or service accounts are being targeted. Enforce strong passwords and phishing-resistant MFA where applicable. Ensure service accounts are not unnecessarily used for interactive logons.

4. **Apply Account Lockout & Audit Controls:** Review domain and local Account Lockout Policy settings to help deter repeated password attempts while avoiding unnecessary disruption to legitimate users. Ensure the relevant Windows Security auditing policies remain enabled.

5. **Document & Escalate:** Record affected accounts, timestamps, source IP addresses, investigation findings, and containment actions. Escalate to Tier 2 or the SOC investigation team if there are indications of lateral movement or successful logons (`4624`) following the failed authentication attempts.

