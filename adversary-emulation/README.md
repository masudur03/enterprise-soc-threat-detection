# Adversary Emulation with MITRE CALDERA

[Enterprise Infrastructure](../enterprise-infrastructure/README.md) · [Operation Debrief (PDF)](caldera-operation-debrief.pdf) · [ATT&CK Coverage Matrix](../threat-detection/mitre-attack/attack-coverage-matrix.svg)

## Overview

I deployed MITRE CALDERA in a segmented enterprise home lab to generate controlled adversary activity on a domain-joined Windows workstation. The objective was to establish known test activity for developing and validating Splunk detections, rather than to demonstrate an uncontrolled compromise or conduct a full incident response investigation.

The exercise focused on discovery, collection, archive creation, and simulated exfiltration within the lab.

## Environment

| Component | Configuration |
| --- | --- |
| Emulation platform | MITRE CALDERA 5.3.0 |
| Emulation server | ATTACK01 (`10.10.30.50`) |
| Target | WS01 (`10.10.10.20`) |
| Domain user | `CORP\emily.carter` |
| Agent privilege | User |
| Agent communication | HTTP, TCP 8888 |
| Adversary profile | Ransack |
| Operation | `INC001- Runsack` |
| Planner | Atomic |
| Objective | Default |
| Operation date | November 30, 2026 (UTC) |

The emulation server was placed in the external lab segment, separate from the corporate and SOC networks. The exercise used a predeployed agent on WS01; it does not demonstrate initial access, privilege escalation, or lateral movement. The observed communication establishes connectivity during the exercise, not the exact final firewall rule configuration.

See [Enterprise Infrastructure](../enterprise-infrastructure/README.md) for the network architecture and baseline segmentation controls.

## Deployment and Agent Validation

CALDERA was deployed and its management interface was verified. The agent subsequently registered on WS01 as an alive, trusted Windows agent running with user-level privileges.

![CALDERA agent connectivity validation](../screenshots/04-adversary-emulation/35-caldera-agent-validation.png)

*Figure 1 — WS01 registered as an alive, trusted Windows agent in the red group, operating at user-level privileges over HTTP.*

This established a controlled post-compromise starting point for the exercise. It also allowed endpoint events to be evaluated against a known user and host context.

[CALDERA deployment evidence](../screenshots/04-adversary-emulation/34-caldera-deployment-validation.png)

## Adversary Profile and Technique Scope

I selected the Ransack adversary profile to exercise a range of discovery and collection behaviors, along with archive creation and simulated data transfer. The profile contains 18 ordered ability entries, including platform-specific alternatives. The completed operation debrief records 11 distinct techniques or sub-techniques; the profile configuration alone does not establish that every listed ability ran.

![Ransack adversary profile](../screenshots/04-adversary-emulation/36-adversary-profile.png)

*Figure 2 — Ransack profile showing its configured abilities, tactics and techniques.*

### ATT&CK technique mapping

| ATT&CK ID | Behavior | Defensive monitoring focus |
| --- | --- | --- |
| T1005 | Data from Local System | File-search activity |
| T1074.001 | Local Data Staging | Staging-related process and file activity |
| T1033 | System Owner/User Discovery | User discovery activity |
| T1087.001 | Local Account Discovery | Account enumeration |
| T1057 | Process Discovery | Process enumeration |
| T1135 | Network Share Discovery | Share enumeration |
| T1018 | Remote System Discovery | Discovery of remote systems and domain infrastructure |
| T1518.001 | Security Software Discovery | Security software enumeration attempts |
| T1069.001 | Local Groups Discovery | Group and permission discovery |
| T1560.001 | Archive via Utility | Archive creation activity |
| T1041 | Exfiltration Over C2 Channel | Potential outbound transfer activity |

The table describes emulated behavior and defensive monitoring objectives, not a claim that every behavior was independently detected. The CALDERA report groups archive creation under exfiltration-related activity; it is a preparatory collection behavior in ATT&CK.


## Operation Results

The operation finished with the following results, calculated from the execution tables in the CALDERA Operations Debrief (pages 4–5).

| Metric | Result |
| --- | ---: |
| Recorded execution entries | 20 |
| Successful entries | 16 |
| Failed entries | 4 |
| Successful cleanup entries (included above) | 2 |
| Distinct ATT&CK techniques/sub-techniques recorded | 11 |

![Completed CALDERA operation results](../screenshots/04-adversary-emulation/37-operation-result.png)

*Figure 3 — Finished operation on WS01 showing successful, failed and cleanup entries.*

The operation reported successful discovery, staging, archive creation and an HTTP upload to the lab CALDERA server. The report supports successful execution of the upload action, but does not independently establish the contents, size, or integrity of the received archive. Three file-staging entries and one antivirus discovery entry failed. The debrief suggests that the failed staging entries involved incorrectly interpreted file-path facts; the precise root cause was not independently verified. Cleanup entries were reported as successful.

An execution success rate of 80% (including cleanup) is not a detection success rate. A failed action may still produce useful telemetry, and successful command execution does not guarantee that the intended information was obtained.

## Operation Debrief

[**View the original CALDERA Operations Debrief (PDF)**](caldera-operation-debrief.pdf)

The ten-page report, exported on November 30, 2026, provides the primary execution evidence for this exercise. Pages 1–3 document operation metadata, agent identity, activity graphs and technique mappings. Pages 4–5 record the individual execution results, while pages 6–10 contain discovered and imported facts.

The report is a CALDERA-generated execution record, not an independently authored incident investigation or a measure of SIEM detection effectiveness. Imported facts should not be interpreted as observed indicators of compromise.

## Integration with Security Monitoring

Windows Security, PowerShell Operational, Sysmon and firewall telemetry were centralized in Splunk before the exercise. The CALDERA operation provided a reference for comparing observed endpoint behavior against expected security events and for developing individual SPL detections and behavioral correlation alerts.

| Telemetry source | Investigative value |
| --- | --- |
| Windows Security | Process execution and account context |
| PowerShell Operational | Script block content |
| Sysmon | Process creation, file activity and network connections |
| pfSense | Network policy enforcement and available connection metadata |

See [SIEM Infrastructure](../enterprise-infrastructure/siem-infrastructure.md) for validated log ingestion and field extraction. See the [ATT&CK coverage matrix](../threat-detection/mitre-attack/attack-coverage-matrix.svg) for detection coverage. Detailed detection and alert validation are documented separately in the threat-detection subproject.

## Scope and Limitations

- Activity was confined to the designated home lab exercise and its target endpoint.
- The operation started with an existing agent; no initial access or lateral movement coverage is claimed.
- CALDERA execution status, collected facts, and SIEM detection outcomes are separate forms of evidence.
- The report includes failures and repeated execution entries; these are retained rather than excluded to inflate results.
- The linked original debrief includes raw commands, internal lab identifiers and discovered or imported facts. Review it for sensitive information before public release.

## Outcome

The exercise established a controlled reference set of adversary behaviors for security monitoring and detection validation, connecting the enterprise infrastructure to the threat detection and behavioral correlation work.

[Return to enterprise infrastructure](../enterprise-infrastructure/README.md)
