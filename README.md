# Enterprise SOC — Threat Detection & Incident Investigation

## Project Overview

I built an enterprise SOC home lab to gain hands-on experience in security monitoring, threat detection and incident investigation. The environment integrates Active Directory, segmented networks, centralized security telemetry and Splunk Enterprise to support the daily workflows of a SOC analyst.

Using MITRE CALDERA, I generated controlled adversary activity, developed and validated detections, and conducted an end-to-end investigation of a finance workstation compromise. The project demonstrates how security events can be transformed into actionable alerts and evidence-based incident findings.

| Security zones | Validated SPL detections | Automated alerts validated | Adversary profiles | Completed investigations |
| :---: | :---: | :---: | :---: | :---: |
| 3 | 11 | 3/3 | 2 | 1 |

**Featured investigation:** [INC-001 — Finance Workstation Compromise and Data Exfiltration](incident-investigation/README.md) · [Professional Incident Report (PDF)](incident-investigation/INC-001-Incident-Report.pdf)

## Enterprise Architecture

<p align="center">
  <img src="enterprise-infrastructure/network-architecture.svg" width="750" alt="Segmented enterprise SOC network architecture">
</p>

The environment is divided into three dedicated network segments. pfSense enforces network access policies, Active Directory provides centralized identity services, and Splunk Enterprise collects endpoint and firewall telemetry for monitoring and investigation.

| Network | Systems and purpose |
| --- | --- |
| Corporate | Windows Server domain controller and domain-joined finance workstation |
| Security Operations | Ubuntu-based Splunk server and Windows analyst workstation |
| External Lab | Kali Linux system hosting MITRE CALDERA for authorized adversary emulation |

## Project Components

| Subproject | Technical focus |
| --- | --- |
| [Enterprise Security Infrastructure & SIEM Engineering](enterprise-infrastructure/README.md) | Network segmentation, firewall policies, Active Directory, endpoint auditing, centralized log ingestion and field extraction |
| [Adversary Emulation](adversary-emulation/README.md) | CALDERA deployment, agent validation, Ransack and Thief operations, and operation debriefs |
| [Threat Detection & Behavioral Correlation](threat-detection/README.md) | SPL detection development, scheduled correlation alerts, ATT&CK mapping and detection validation |
| [Security Incident Investigation](incident-investigation/README.md) | Alert triage, endpoint and network analysis, threat hunting, evidence preservation and incident reporting |

## End-to-End Incident Investigation

The Ransack operation supported initial detection development and validation. The subsequent Thief operation, conducted on December 3, 2026, brought the detection and investigation components together in an authorized, assumed-compromise scenario using synthetic financial documents.

### SOC Investigation Workflow

```mermaid
flowchart LR
    A[Adversary<br/>emulation] --> B[Security<br/>monitoring]
    B --> C[Detection and<br/>alert triage]
    C --> D[Incident<br/>investigation]
    D --> E[Findings and<br/>reporting]
```

### Adversary Emulation

I deployed MITRE CALDERA within the external lab network and configured controlled agent communication with a domain-joined Windows workstation. Two adversary profiles were used to support detection development and end-to-end SOC validation.

| Adversary Profile | Objective |
| --- | --- |
| Ransack | Generate adversary behavior for individual detection development, testing and refinement. |
| Thief | Execute a multi-stage attack involving reconnaissance, data collection, staging and exfiltration to validate automated alerting and incident investigation. |

Both operations were mapped to MITRE ATT&CK techniques, providing a structured approach to evaluating endpoint visibility and detection capabilities.

[Adversary Emulation Documentation](adversary-emulation/README.md) · [Ransack Debrief](adversary-emulation/ransack/caldera-operation-debrief-ransack.pdf) · [Thief Debrief](adversary-emulation/thief/caldera-operation-debrief-thief.pdf)

### Threat Detection and Alerting

I developed 11 behavior-specific SPL searches using Sysmon process creation events and PowerShell script block logging. These searches are saved as reports for analyst review. Three scheduled correlation alerts identify clusters of related activity on the same endpoint.

All three correlation alerts triggered automatically during the Thief operation, validating the monitoring workflow against a multi-stage adversary exercise.

| Correlation alert | Behavioral focus | Trigger time (UTC) |
| --- | --- | --- |
| [COR-001 — Suspicious Reconnaissance](threat-detection/correlation-alerts/COR-001.md) | Multiple discovery techniques | 09:22 |
| [COR-002 — Potential Data Collection and Staging](threat-detection/correlation-alerts/COR-002.md) | File enumeration, staging and compression | 09:32 |
| [COR-003 — Potential Data Exfiltration](threat-detection/correlation-alerts/COR-003.md) | Archive and HTTP upload activity | 09:32 |

![Three triggered correlation alerts in Splunk](screenshots/08-incident-investigation/INC-001-03-multiple-correlation-alerts.png)

*All three scheduled Medium-severity correlation alerts triggered during INC-001.*

[Detection documentation](threat-detection/README.md) · [Validation and tuning](threat-detection/validation/README.md)

### Featured Incident — INC-001

**Finance Workstation Compromise and Data Exfiltration**

The investigation began with a suspicious reconnaissance alert on WS01. I examined the related endpoint events, identified the originating process and expanded the investigation to reconstruct the adversary's activity. Subsequent analysis correlated endpoint and network evidence to determine the nature, scope and impact of the compromise.

| Investigation stage | Work performed |
| --- | --- |
| Alert triage | Reviewed correlated discovery activity and identified relevant events for further investigation |
| Endpoint investigation | Pivoted through Sysmon process ancestry and analyzed 15 associated PowerShell process creation events |
| Evidence correlation | Examined PowerShell script blocks, firewall logs and packet captures to corroborate the observed activity |
| Network forensics | Investigated C2 communication and confirmed data exfiltration through captured HTTP traffic |
| Threat hunting and scope | Searched available enterprise telemetry using executable hashes and network indicators to identify additional affected endpoints |
| Incident reporting | Preserved evidence, reconstructed the timeline, documented IOCs, assessed impact and developed response recommendations |

The investigation confirmed C2 communication and data exfiltration, with three documents recovered from captured network traffic. No additional affected endpoints were identified within the available telemetry. The incident was assessed as High severity within the exercise, and the investigation was completed with documented findings and recommended response actions. Remediation was outside the scope of the project.

[**Explore the complete incident investigation**](incident-investigation/README.md) · [**Read the professional incident report (PDF)**](incident-investigation/INC-001-Incident-Report.pdf)

## MITRE ATT&CK Coverage

![MITRE ATT&CK detection coverage matrix](threat-detection/mitre-attack/attack-coverage-matrix.svg)

The detection system maps 11 techniques and sub-techniques across Discovery, Collection and Exfiltration. The matrix distinguishes validated behavior-specific detection patterns from partial or indirect coverage. Incident-specific technique mappings are documented in the investigation report.

[Coverage documentation](threat-detection/mitre-attack/README.md) · [ATT&CK Navigator layer](threat-detection/mitre-attack/attack-navigator-layer.json)

## Technologies

| Area | Technologies |
| --- | --- |
| Virtualization and network security | VMware Workstation, pfSense |
| Enterprise identity and endpoints | Active Directory, Windows Server 2022, Windows 11 Enterprise |
| SIEM and log collection | Splunk Enterprise, Splunk Universal Forwarder, Ubuntu Server |
| Endpoint telemetry | Sysmon, Windows Security logs, PowerShell Script Block Logging, Microsoft Defender |
| Adversary emulation | MITRE CALDERA, Kali Linux |
| Network and evidence analysis | Wireshark, PowerShell |
| Threat mapping | MITRE ATT&CK, ATT&CK Navigator |

## SOC Skills Demonstrated

- **Security monitoring:** Centralized security telemetry, validated log ingestion and investigated visibility gaps.
- **Detection development:** Developed SPL searches, configured behavioral correlation alerts and validated automated triggering.
- **Alert triage and investigation:** Analyzed suspicious activity, examined process ancestry and correlated evidence across multiple data sources.
- **Threat hunting:** Used host and network indicators to investigate the extent of compromise.
- **Digital forensics:** Preserved and hashed evidence and analyzed network captures to corroborate incident findings.
- **Incident reporting:** Documented technical findings, attack timelines, indicators of compromise, impact and recommended response actions.
