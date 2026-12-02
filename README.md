# Enterprise SOC Threat Detection & Adversary Emulation

## Project Overview

I built a segmented virtual enterprise environment to simulate security operations, centralize security telemetry, and detect adversary behavior. Using Splunk Enterprise and MITRE CALDERA, I developed and tested behavior-specific detections against activity generated on a domain-joined Windows workstation.

The project connects enterprise security infrastructure, controlled adversary emulation, and threat detection into a functional SOC monitoring workflow.

| Security zones | Individual SPL detections | Scheduled correlation alerts | ATT&CK technique mappings |
| :---: | :---: | :---: | :---: |
| 3 | 11 | 3 | 11 |

## Enterprise Architecture

<p align="center">
  <img src="enterprise-infrastructure/network-architecture.svg" width="750" alt="Segmented enterprise SOC network architecture">
</p>

The environment consists of three dedicated network segments: Corporate, Security Operations, and External Lab. pfSense enforces network access policies, Active Directory provides centralized identity services, and Splunk Enterprise collects security telemetry from Windows systems and the firewall.

- **Corporate:** Windows Server domain controller and domain-joined finance workstation.
- **Security Operations:** Ubuntu-based Splunk server and Windows analyst workstation.
- **External Lab:** Kali Linux system hosting MITRE CALDERA for controlled adversary emulation.

[Explore the enterprise infrastructure](enterprise-infrastructure/README.md)

## Adversary Emulation

I used the MITRE CALDERA Ransack profile to generate controlled discovery, collection, staging, archive-related and simulated data transfer activity on the finance workstation. The exercise used a predeployed agent under standard user privileges in an assumed-compromise scenario.

The original operation recorded 20 execution entries across 11 ATT&CK techniques and sub-techniques, including successful and failed actions. Its execution records provided a reference for comparing expected behaviors with observed security telemetry.

[Explore adversary emulation](adversary-emulation/README.md) · [View operation debrief](adversary-emulation/caldera-operation-debrief.pdf)

## Threat Detection & Behavioral Correlation

I developed 11 individual SPL detection searches using Sysmon process creation events and PowerShell script block telemetry. These searches are saved as reports for analyst review. Three additional scheduled correlation alerts combine related behavioral signals on the same endpoint.

| Correlation alert | Detection logic | Severity | Validation |
| --- | --- | --- | --- |
| [COR-001 — Suspicious Reconnaissance](threat-detection/correlation-alerts/COR-001.md) | At least 3 distinct discovery signals in a 10-minute bucket | Medium | Historical and automated |
| [COR-002 — Potential Data Collection and Staging](threat-detection/correlation-alerts/COR-002.md) | 3 distinct collection and staging signals in a 30-minute bucket | Medium | Historical |
| [COR-003 — Potential Data Exfiltration](threat-detection/correlation-alerts/COR-003.md) | Archive and upload-related signals in a 10-minute bucket | Medium | Historical |

### Automated Alert Validation

During a subsequent CALDERA exercise on December 2, 2026, the scheduled COR-001 alert triggered at 07:52 UTC. The associated results showed eight correlated events across seven distinct ATT&CK technique labels on WS01, exceeding the threshold of three.

![Scheduled reconnaissance alert in Splunk](screenshots/07-live-alert-validation/COR-001-live-alert-validation.png)

*Figure — Automated COR-001 alert recorded in Splunk Triggered Alerts.*

All three correlation searches returned qualifying historical results. Automated triggering was confirmed for COR-001; COR-002 and COR-003 remain pending automated validation after a subsequent emulation failed to generate the required staging and downstream activity.

[Explore threat detection](threat-detection/README.md) · [View validation and tuning](threat-detection/validation/README.md)

## MITRE ATT&CK Coverage

![MITRE ATT&CK detection coverage matrix](threat-detection/mitre-attack/attack-coverage-matrix.svg)

The detection system maps 11 techniques and sub-techniques across Discovery (7), Collection (3), and Exfiltration (1). Coverage represents specific tested behavioral patterns, with partial or indirect mappings identified separately.

[Explore ATT&CK coverage and Navigator layer](threat-detection/mitre-attack/README.md)

## Repository Navigation

| Subproject | Documentation |
| --- | --- |
| [Enterprise Security Infrastructure & SIEM Engineering](enterprise-infrastructure/README.md) | [Network](enterprise-infrastructure/network-infrastructure.md) · [Identity](enterprise-infrastructure/identity-infrastructure.md) · [SIEM](enterprise-infrastructure/siem-infrastructure.md) |
| [Adversary Emulation](adversary-emulation/README.md) | CALDERA deployment, agent validation, exercise results and operation debrief |
| [Threat Detection & Behavioral Correlation](threat-detection/README.md) | [Individual detections](threat-detection/detections/) · [Correlation alerts](threat-detection/correlation-alerts/) · [ATT&CK coverage](threat-detection/mitre-attack/README.md) · [Validation and tuning](threat-detection/validation/README.md) |

## Technologies

| Area | Technologies |
| --- | --- |
| Virtualization and network security | VMware Workstation, pfSense |
| Enterprise identity and endpoints | Active Directory, Windows Server 2022, Windows 11 Enterprise |
| Security monitoring | Splunk Enterprise, Universal Forwarder, Ubuntu Server |
| Endpoint telemetry | Microsoft Sysmon, Windows Security, PowerShell logging, Microsoft Defender |
| Adversary emulation and threat mapping | Kali Linux, MITRE CALDERA, MITRE ATT&CK Navigator |

## Skills Demonstrated

- Enterprise network segmentation, firewall policy enforcement and centralized identity services.
- Security telemetry ingestion, field extraction and cross-event process correlation.
- SPL detection development, behavioral correlation and scheduled alert configuration.
- Adversary-informed testing, ATT&CK mapping and evidence-based detection refinement.
- Systematic troubleshooting of missing telemetry and alert conditions, with documented validation results.

## Outcome

The project establishes a functional SOC monitoring environment that connects centralized security telemetry with adversary-informed detection and automated alerting. It demonstrates practical experience with the workflows that support security monitoring, alert triage and threat investigations.
