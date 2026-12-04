# Adversary Emulation with MITRE CALDERA

[Enterprise Infrastructure](../enterprise-infrastructure/README.md) · [Threat Detection](../threat-detection/README.md) · [Incident Investigation](../incident-investigation/README.md)

## Overview

I integrated MITRE CALDERA into a segmented enterprise SOC environment to generate realistic endpoint and network activity for detection development, alert validation, and incident investigation.

The exercise was conducted under an assumed-compromise model using an intentionally deployed agent on a Finance department workstation. All activity remained within the designated lab environment, and the targeted documents contained synthetic data.

Two operations supported different stages of the project:

| Operation | Date (UTC) | Objective |
|---|---|---|
| Ransack | November 30, 2026 | Develop and validate individual detections and establish behavioral correlation coverage. |
| Thief | December 3, 2026 | Validate the complete SOC workflow, from scheduled alert generation to incident investigation and forensic recovery. |

## 1. Emulation Environment

| Component | Configuration |
|---|---|
| Platform | MITRE CALDERA 5.3.0 |
| Emulation server | ATTACK01 (`10.10.30.50`) |
| Target endpoint | WS01 (`10.10.10.20`) |
| Target operating system | Windows 11 Enterprise |
| Domain account | `CORP\emily.carter` |
| Agent privilege | User |
| Communication | HTTP over TCP 8888 |
| Planner | Atomic |
| Objective | Default |
| SIEM | Splunk Enterprise |

ATTACK01 was hosted in the external lab segment, separate from the corporate and SOC networks. This allowed adversary-generated activity to traverse the enterprise firewall and be correlated with endpoint telemetry.

![CALDERA deployment validation](../screenshots/04-adversary-emulation/34-caldera-deployment-validation.png)

*CALDERA management interface following deployment.*

### Controlled network communication

The baseline pfSense policy restricted communication between network segments. I configured a designated exception for WS01 to communicate with ATTACK01 over TCP 8888 during the exercise, rather than permitting unrestricted access between the corporate and external lab networks.

The exception was an exercise prerequisite. Its purpose was to generate observable C2 and file-transfer traffic for the SOC investigation.

See the [network infrastructure documentation](../enterprise-infrastructure/network-infrastructure.md) for the underlying segmentation and firewall design.

### Agent deployment and validation

I intentionally deployed the CALDERA Windows agent on WS01 under the Finance employee account and verified its registration, connectivity and user-level execution context in the management interface.

![CALDERA agent validation](../screenshots/04-adversary-emulation/35-caldera-agent-validation.png)

*Registered Windows agent operating under standard user privileges.*

## 2. Ransack — Detection Development

The initial Ransack operation provided the reference activity used to develop individual SPL detections and establish behavioral correlation across discovery, collection, staging and exfiltration-related events.

![Ransack adversary profile](../screenshots/04-adversary-emulation/36-adversary-profile.png)

*Configured Ransack adversary profile and associated abilities.*

| Operation attribute | Value |
|---|---|
| Operation name | `INC001- Runsack` |
| Date | November 30, 2026 |
| Recorded execution entries | 20 |
| Successful entries | 16, including two cleanup entries |
| Failed entries | 4 |
| Distinct mapped techniques | 11 |

![Ransack operation results](../screenshots/04-adversary-emulation/37-operation-result.png)

*Completed Ransack operation and recorded execution results.*

The operation generated telemetry for user and account discovery, process and network share enumeration, remote system discovery, permission group discovery, file collection, archive creation and attempted data transfer. Three file-staging entries and one antivirus discovery entry failed. These results informed the subsequent exercise design, with a stronger focus on completing the collection and exfiltration chain.

The original operation recorded a successful upload action; the transferred contents were not independently recovered during this phase.

[View Ransack Operations Debrief (PDF)](ransack/caldera-operation-debrief-ransack.pdf)

## 3. Thief — End-to-End SOC Validation

The second operation was designed around a Finance workstation compromise and data exfiltration scenario. Instead of focusing primarily on isolated detection matches, the objective was to evaluate how the SOC identified, correlated and investigated a complete sequence of related adversary behaviors.

| Operation attribute | Value |
|---|---|
| Operation name | `INC-01-Thief` |
| Date | December 3, 2026 |
| State | Finished |
| First recorded action (UTC) | 09:13:39 |
| Operation completion (UTC) | 09:24:17 |
| Recorded execution entries | 15 |
| Successful entries | 14, including two cleanup entries |
| Failed entries | 1 (antivirus discovery) |
| Distinct mapped techniques in debrief | 10 |
| Associated incident | INC-001 |

### Adversary activity

| Stage | Observed behavior |
|---|---|
| Discovery | Enumeration of user, account, share, process, security software and domain infrastructure information. |
| Collection | Identification and collection of three financial and payroll documents. |
| Staging | Preparation of collected documents and creation of a ZIP archive. |
| Exfiltration | HTTP transfer of the archive to the designated CALDERA server. |
| Cleanup | Removal commands targeting the archive and staging directory. |

The operation completed its primary collection and transfer objective despite the unsuccessful antivirus discovery action. CALDERA recorded successful cleanup actions; the incident investigation independently observed the associated deletion commands but did not verify the resulting filesystem state.

[View Thief Operations Debrief (PDF)](thief/caldera-operation-debrief-thief.pdf)

## 4. MITRE ATT&CK Technique Scope

The following techniques represent the combined behavior recorded in the two operation debriefs. They connect the emulation exercises to the defensive monitoring objectives of the project.

| Tactic | Technique | ID | Operation |
|---|---|---|---|
| Discovery | System Owner/User Discovery | T1033 | Both |
| Discovery | Local Account Discovery | T1087.001 | Both |
| Discovery | Process Discovery | T1057 | Both |
| Discovery | Network Share Discovery | T1135 | Both |
| Discovery | Remote System Discovery | T1018 | Both |
| Discovery | Security Software Discovery | T1518.001 | Both |
| Discovery | Permission Groups Discovery: Local Groups | T1069.001 | Ransack |
| Collection | Data from Local System | T1005 | Both |
| Collection | Local Data Staging | T1074.001 | Both |
| Collection | Archive via Utility | T1560.001 | Both |
| Exfiltration | Exfiltration Over C2 Channel | T1041 | Both |

For implemented detection coverage, see the [ATT&CK coverage matrix](../threat-detection/mitre-attack/attack-coverage-matrix.svg). Additional behaviors identified during the investigation are mapped in the [INC-001 incident report](../incident-investigation/INC-001-Incident-Report.pdf).

## 5. Security Monitoring and Live Alert Validation

Before running the operations, Windows Security, Sysmon, PowerShell Operational and pfSense telemetry were centralized in Splunk. The initial exercise supported the development of 11 individual SPL detections and three behavioral correlation alerts.

The Thief operation subsequently generated all three scheduled correlation alerts:

| Alert | Trigger time (UTC) | Severity |
|---|---|---|
| [COR-001 — Suspicious Reconnaissance](../threat-detection/correlation-alerts/COR-001.md) | 09:22 | Medium |
| [COR-002 — Potential Data Collection and Staging](../threat-detection/correlation-alerts/COR-002.md) | 09:32 | Medium |
| [COR-003 — Potential Data Exfiltration](../threat-detection/correlation-alerts/COR-003.md) | 09:32 | Medium |

![Live correlation alerts generated during Thief](../screenshots/08-incident-investigation/INC-001-03-multiple-correlation-alerts.png)

*All three scheduled correlation alerts triggered during or following the December 3 operation.*

The alerts provided the starting point for a structured SOC investigation. The CALDERA debrief served as a reference record, while endpoint logs, firewall events and packet captures were used to establish the actual investigative findings.

## 6. Integration with Incident Investigation

The Thief operation became the basis of **INC-001 — Finance Workstation Compromise and Data Exfiltration**.

The investigation traced 15 PowerShell process creation events to a common agent instance, correlated the upload activity with firewall telemetry, and examined the associated network connection in Wireshark.

Packet analysis confirmed successful archive transmission and an HTTP 200 OK response. A 791-byte ZIP archive was recovered from the captured HTTP request body and successfully extracted, recovering all three targeted documents.

![Recovered documents](../screenshots/08-incident-investigation/INC-001-16-exfiltered-file-recovery.png)

*Three documents recovered from the transmitted archive during network forensic analysis.*

Enterprise-wide hash-based and network-based threat hunting identified no additional affected endpoints within the available telemetry. The incident was assessed as High severity, with containment, eradication and recovery recommendations documented in the formal report.

- [Full Incident Investigation](../incident-investigation/README.md)
- [Professional Incident Report (PDF)](../incident-investigation/INC-001-Incident-Report.pdf)

## 7. Outcome

Together, the two operations connected enterprise infrastructure, adversary emulation, detection development and incident investigation into a single SOC workflow. Ransack established the detection development foundation, while Thief demonstrated live alert generation, cross-source evidence correlation, network forensic recovery and incident reporting.

The scope was limited to authorized activity on the designated workstation. Initial access exploitation, privilege escalation and lateral movement were outside the exercise objectives.

---

[Return to Main Project](../README.md)
