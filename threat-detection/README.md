# Threat Detection & Behavioral Correlation

## Overview

I developed a Windows-focused detection system in Splunk Enterprise using telemetry from controlled MITRE CALDERA emulation and manual validation. The objective was to identify individual adversary behaviors, correlate related activity on the same endpoint, and generate actionable alerts for SOC monitoring.

| Individual detections | Scheduled correlation alerts | ATT&CK mappings | Automated alerts validated |
| ---: | ---: | ---: | ---: |
| 11 | 3 | 11 | 3 of 3 |

## Detection Architecture

The detection system uses centralized endpoint telemetry collected through the enterprise SIEM infrastructure. Individual SPL searches are saved as reports for analyst review, while correlation searches are configured as scheduled alerts.

| Data source | Index | Event ID | Detection use |
| --- | --- | --- | --- |
| Microsoft Sysmon | `sysmon` | 1 | Process creation, command-line activity, user and parent-process context |
| PowerShell Operational | `windows` | 4104 | Script block content, discovery, collection, archive and upload-related activity |

Windows Security, Defender and pfSense logs provide additional investigative context but are not direct inputs to these detection searches and correlation rules.

See [SIEM Infrastructure](../enterprise-infrastructure/siem-infrastructure.md) for the telemetry pipeline and [Adversary Emulation](../adversary-emulation/README.md) for the controlled test activity.

## Individual Detections

Each detection document includes the implemented SPL, logic explanation, validation evidence, analyst considerations and coverage limitations.

| Detection | ATT&CK technique | Tactic | Data source |
| --- | --- | --- | --- |
| [DET-001](detections/DET-001.md) | T1005 — Data from Local System | Collection | PowerShell |
| [DET-002](detections/DET-002.md) | T1074.001 — Local Data Staging | Collection | PowerShell |
| [DET-003](detections/DET-003.md) | T1033 — System Owner/User Discovery | Discovery | Sysmon |
| [DET-004](detections/DET-004.md) | T1087.001 — Local Account Discovery | Discovery | PowerShell |
| [DET-005](detections/DET-005.md) | T1057 — Process Discovery | Discovery | PowerShell |
| [DET-006](detections/DET-006.md) | T1135 — Network Share Discovery | Discovery | Sysmon |
| [DET-007](detections/DET-007.md) | T1018 — Remote System Discovery | Discovery | Sysmon |
| [DET-008](detections/DET-008.md) | T1518.001 — Security Software Discovery | Discovery | Sysmon |
| [DET-009](detections/DET-009.md) | T1069.001 — Permission Groups Discovery: Local Groups | Discovery | Sysmon |
| [DET-010](detections/DET-010.md) | T1560.001 — Archive via Utility | Collection | PowerShell |
| [DET-011](detections/DET-011.md) | T1041 — Exfiltration Over C2 Channel | Exfiltration | PowerShell |

Risk labels provide investigative context rather than a determination of malicious intent. The searches cover specific observed behavior patterns, including partial and indirect technique mappings.

## Behavioral Correlation and Alerting

The three correlation searches aggregate matching events by endpoint and fixed time interval, using distinct technique counts to identify clusters of potentially suspicious activity. All three are configured as scheduled Medium-severity Splunk alerts.

| Alert | Correlation requirement | Historical validation | Automated triggering |
| --- | --- | --- | --- |
| [COR-001 — Suspicious Reconnaissance](correlation-alerts/COR-001.md) | At least 3 discovery technique labels within a 10-minute bucket | Validated | Confirmed |
| [COR-002 — Potential Data Collection and Staging](correlation-alerts/COR-002.md) | 3 collection technique labels within a 30-minute bucket | Validated | Confirmed |
| [COR-003 — Potential Data Exfiltration](correlation-alerts/COR-003.md) | 2 archive/upload technique labels within a 10-minute bucket | Validated | Confirmed |

### Automated Alert Validation

COR-001 first triggered automatically during repeat Ransack emulation on December 2, 2026. Its search returned eight matching events across seven distinct technique labels on WS01.

During the Thief operation on December 3, all three scheduled correlation alerts triggered successfully, without changes to their logic or thresholds.

| Alert | Trigger time (UTC) |
| --- | --- |
| COR-001 | 09:22 |
| COR-002 | 09:32 |
| COR-003 | 09:32 |

![Live correlation alert validation](../screenshots/08-incident-investigation/INC-001-03-multiple-correlation-alerts.png)

*Figure 1 — Scheduled alert generation during INC-001.*

The [incident investigation](../incident-investigation/README.md) correlated the alerts with endpoint and network evidence and confirmed data exfiltration through packet analysis and archive recovery.

## MITRE ATT&CK Coverage

![Enterprise SOC ATT&CK detection coverage](mitre-attack/attack-coverage-matrix.svg)

The matrix maps 11 technique and subtechnique identifiers across Discovery, Collection and Exfiltration. Green indicates a validated behavior-specific pattern; amber indicates partial or indirect evidence. Neither color represents comprehensive technique coverage.

[View coverage documentation](mitre-attack/README.md) | [Download Navigator layer](mitre-attack/attack-navigator-layer.json)

## Validation and Refinement

All 11 individual detection searches returned relevant test telemetry. I subsequently reviewed the searches for unnecessary environment-specific restrictions and consistent analyst output fields, removing a hardcoded hostname in DET-001, adding technique metadata in DET-003 and restoring host visibility in DET-004. The revised searches were retested.

During repeat emulation, a failed staging-directory creation prevented subsequent staging, archive and upload behaviors from executing. I investigated the underlying telemetry and operation debrief before deciding to retain the correlation thresholds. The subsequent Thief operation generated the required activity and all three scheduled alerts triggered successfully.

The [Detection Validation and Tuning Summary](validation/README.md) documents the methodology, refinements, troubleshooting findings and remaining limitations, including fixed time buckets, incomplete technique coverage and the need for corroborating evidence.

## Outcome

The project demonstrates the ability to translate endpoint telemetry into documented SPL detection searches, correlate multiple behavioral signals, configure scheduled alerts, and validate detection logic through controlled adversary emulation
