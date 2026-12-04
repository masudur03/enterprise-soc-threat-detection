# Enterprise SOC — Threat Detection & Incident Investigation

## Project Overview

I built a segmented enterprise home lab to develop practical SOC analyst skills, from centralized security monitoring and detection development to alert triage, threat hunting and incident investigation.

The environment integrates Active Directory, pfSense, Splunk Enterprise and Windows endpoint telemetry. Using MITRE CALDERA, I generated controlled adversary activity to validate the detection system and investigate a finance workstation compromise from the initial security alert through confirmed data exfiltration.

| Security zones | SPL detections | Automated correlation alerts validated | Adversary profiles | Completed investigations |
| :---: | :---: | :---: | :---: | :---: |
| 3 | 11 | 3/3 | 2 | 1 |

**Featured investigation:** [INC-001 — Finance Workstation Compromise and Data Exfiltration](incident-investigation/README.md) · [Professional Incident Report (PDF)](incident-investigation/INC-001-Incident-Report.pdf)

## Enterprise Architecture

<p align="center">
  <img src="enterprise-infrastructure/network-architecture.svg" width="750" alt="Segmented enterprise SOC network architecture">
</p>

The environment is divided into three dedicated network segments, with pfSense enforcing access policies between them. Active Directory provides centralized identity services, while Splunk Enterprise collects endpoint and firewall telemetry for security monitoring and investigation.

| Network | Systems and purpose |
| --- | --- |
| Corporate | Windows Server domain controller and domain-joined finance workstation |
| Security Operations | Ubuntu-based Splunk server and Windows analyst workstation |
| External Lab | Kali Linux system hosting MITRE CALDERA for authorized adversary emulation |

## Project Components

| Subproject | Technical focus |
| --- | --- |
| [Enterprise Security Infrastructure & SIEM Engineering](enterprise-infrastructure/README.md) | Network segmentation, firewall policies, Active Directory, endpoint auditing, centralized log ingestion and field extraction |
| [Adversary Emulation](adversary-emulation/README.md) | CALDERA deployment, agent validation, Ransack and Thief exercises, and documented operation results |
| [Threat Detection & Behavioral Correlation](threat-detection/README.md) | 11 validated SPL detections, three scheduled correlation alerts, ATT&CK mapping and detection refinement |
| [Security Incident Investigation](incident-investigation/README.md) | Alert triage, process ancestry analysis, threat hunting, network forensics, evidence preservation and incident reporting |

## End-to-End Incident Investigation

The project progressed from generating known adversary behaviors for detection development to investigating a complete security incident. The initial Ransack operation supported individual detection testing, while the Thief operation exercised the full SOC workflow on December 3, 2026.

The investigation was conducted within an authorized, assumed-compromise lab scenario using synthetic financial documents. Initial access exploitation was outside the scope of the exercise.

### SOC Investigation Workflow

```mermaid
flowchart TD
    A[Adversary emulation] --> B[Endpoint and firewall telemetry]
    B --> C[Splunk detection and correlation]
    C --> D[Alert triage and process analysis]
    D --> E[Network investigation and file recovery]
    E --> F[Threat hunting and scope assessment]
    F --> G[Incident findings and reporting]
```

### Detection and Alert Triage

I developed 11 behavior-specific SPL searches using Sysmon process creation events and PowerShell script block logs. The searches are saved as reports for analyst review, while three scheduled correlation alerts identify clusters of related activity on the same endpoint.

All three correlation alerts triggered automatically during the Thief operation.

| Correlation alert | Behavioral focus | Trigger time (UTC) |
| --- | --- | --- |
| [COR-001 — Suspicious Reconnaissance](threat-detection/correlation-alerts/COR-001.md) | Multiple discovery techniques | 09:22 |
| [COR-002 — Potential Data Collection and Staging](threat-detection/correlation-alerts/COR-002.md) | File enumeration, staging and compression | 09:32 |
| [COR-003 — Potential Data Exfiltration](threat-detection/correlation-alerts/COR-003.md) | Archive creation and HTTP upload indicators | 09:32 |

![Three triggered correlation alerts in Splunk](screenshots/08-incident-investigation/INC-001-03-multiple-correlation-alerts.png)

*Scheduled correlation alerts generated during INC-001. All three alerts were configured with Medium severity.*

[Detection documentation](threat-detection/README.md) · [Validation and tuning](threat-detection/validation/README.md)

### Featured Incident — INC-001

**Finance Workstation Compromise and Data Exfiltration**

Starting with the reconnaissance alert, I pivoted through Sysmon process creation records to identify the originating executable and reconstruct 15 associated PowerShell process creation events. PowerShell script block logs revealed file collection, archive creation and upload activity. Firewall logs and packet-level evidence corroborated communication with the identified C2 destination.

Using Wireshark and PowerShell, I recovered a 791-byte ZIP archive from the captured HTTP request body and extracted three financial and payroll documents. I then conducted hash-based and network-based threat hunts across available telemetry to assess the scope of the compromise.

| Incident finding | Result |
| --- | --- |
| Affected endpoint | WS01 — Finance workstation |
| Affected account | `CORP\emily.carter` |
| Assessed incident severity | High |
| Associated PowerShell process creation events | 15 |
| C2 communication | Confirmed |
| Data exfiltration | Confirmed by captured payload and HTTP response |
| Recovered documents | 3 |
| Additional affected endpoints | None identified in available telemetry |
| Investigation status | Completed |

![Documents recovered from captured network traffic](screenshots/08-incident-investigation/INC-001-16-exfiltered-file-recovery.png)

*Documents extracted from the archive recovered during network forensic analysis.*

The investigation includes an attack timeline, indicators of compromise, evidence integrity records, MITRE ATT&CK mappings, impact assessment and recommended containment, eradication and recovery actions. Remediation was not performed as part of the investigation.

[**Explore the complete incident investigation**](incident-investigation/README.md) · [**Read the professional incident report (PDF)**](incident-investigation/INC-001-Incident-Report.pdf)

## MITRE ATT&CK Coverage

![MITRE ATT&CK detection coverage matrix](threat-detection/mitre-attack/attack-coverage-matrix.svg)

The detection system maps 11 techniques and sub-techniques across Discovery, Collection and Exfiltration. The matrix distinguishes validated behavior-specific detection patterns from partial or indirect coverage. Incident-specific technique mappings are documented separately in the investigation report.

[Coverage documentation](threat-detection/mitre-attack/README.md) · [ATT&CK Navigator layer](threat-detection/mitre-attack/attack-navigator-layer.json)

## Technologies

| Area | Technologies |
| --- | --- |
| Virtualization and network security | VMware Workstation, pfSense |
| Enterprise identity and endpoints | Active Directory, Windows Server 2022, Windows 11 Enterprise |
| SIEM and log collection | Splunk Enterprise, Splunk Universal Forwarder, Ubuntu Server |
| Endpoint security telemetry | Microsoft Sysmon, Windows Security logs, PowerShell Script Block Logging, Microsoft Defender |
| Adversary emulation | MITRE CALDERA, Kali Linux |
| Network forensics and evidence analysis | Wireshark, PowerShell |
| Threat mapping | MITRE ATT&CK, ATT&CK Navigator |

## SOC Skills Demonstrated

- **Security monitoring:** Centralized endpoint and network telemetry, validated log ingestion and investigated missing event coverage.
- **Detection development:** Developed and tested SPL searches, behavioral correlation logic and scheduled alert configurations.
- **Alert triage and investigation:** Analyzed suspicious activity, pivoted through process ancestry and correlated evidence across multiple telemetry sources.
- **Threat hunting:** Used executable hashes and network indicators to assess the scope of compromise.
- **Digital forensics:** Preserved and hashed evidence, analyzed HTTP traffic and recovered transmitted files through manual file carving.
- **Incident reporting:** Documented technical findings, attack timelines, indicators of compromise, business impact and recommended response actions.

