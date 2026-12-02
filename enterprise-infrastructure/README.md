# Enterprise Security Infrastructure & SIEM Engineering

## Overview

I designed and deployed a segmented virtual enterprise environment to support centralized security monitoring, controlled adversary emulation, and threat detection. The environment combines network segmentation, Active Directory identity services, Windows endpoint auditing, and centralized security telemetry in Splunk Enterprise.

The objective was to establish a functional SOC monitoring environment and validate the availability of security events and investigation-relevant fields before developing detection logic.

## Network Architecture

<p align="center">
  <img src="network-architecture.svg" width="600" alt="Enterprise SOC network architecture">
</p>

[View the full network architecture diagram](network-architecture.svg)

| Security zone | Subnet | Systems |
| --- | --- | --- |
| Corporate | `10.10.10.0/24` | DC01, WS01 |
| Security Operations | `10.10.20.0/24` | SIEM01, SOC-WS01 |
| External Lab | `10.10.30.0/24` | ATTACK01 |

pfSense (FW01) provides routing and firewall policy enforcement between the three lab networks. Corporate endpoints forward security events to the SIEM through a designated firewall exception, while the analyst workstation accesses Splunk from the SOC network. The external lab provides a dedicated segment for controlled adversary emulation.

## Technical Documentation

| Document | Focus |
| --- | --- |
| [Network Infrastructure and Security Segmentation](network-infrastructure.md) | VMware virtual networks, pfSense firewall policies, inter-network access restrictions and firewall enforcement validation. |
| [Enterprise Identity Infrastructure and Security Auditing](identity-infrastructure.md) | Active Directory, internal DNS, departmental organizational units, employee provisioning, security auditing and domain authentication. |
| [Centralized SIEM Infrastructure and Security Telemetry](siem-infrastructure.md) | Splunk deployment, Windows and Sysmon ingestion, field extraction, Defender telemetry, process correlation and centralized firewall monitoring. |

## Technology Stack

| Technology | Purpose |
| --- | --- |
| VMware Workstation | Virtualization and dedicated network segments |
| pfSense | Routing, firewall enforcement and network security logging |
| Windows Server 2022 | Active Directory Domain Services and DNS |
| Windows 11 Enterprise | Corporate endpoint and analyst workstation |
| Ubuntu Server | Splunk Enterprise hosting |
| Splunk Enterprise and Universal Forwarder | Centralized log collection, indexing and analysis |
| Microsoft Sysmon | Detailed endpoint activity monitoring |
| Microsoft Defender and PowerShell logging | Antivirus and script execution visibility |
| Kali Linux and MITRE CALDERA | Controlled adversary emulation |

## Validated Security Capabilities

| Capability | Validation evidence |
| --- | --- |
| Network segmentation | [Blocked corporate traffic](../screenshots/01-infrastructure/07-lan-firewall-enforcement-validation.png) and [restricted SOC TCP connections](../screenshots/03-siem-infrastructure/17-soc-tcp-segmentation-validation.png) |
| Enterprise identity and authentication | [Employee provisioning](../screenshots/02-identity-infrastructure/13-active-directory-employee-provisioning.png) and [domain workstation authentication](../screenshots/02-identity-infrastructure/15-domain-workstation-authentication.png) |
| Centralized endpoint telemetry | [Windows event ingestion](../screenshots/03-siem-infrastructure/21-centralized-windows-telemetry-validation.png) and [Sysmon ingestion](../screenshots/03-siem-infrastructure/22-centralized-sysmon-ingestion-validation.png) from DC01 and WS01 |
| Antivirus monitoring | [EICAR detection and remediation events](../screenshots/03-siem-infrastructure/23-defender-eicar-detection-remediation.png) |
| Script execution visibility | [PowerShell script block logging](../screenshots/03-siem-infrastructure/31-powershell-script-block-logging-validation.png) |
| Endpoint activity reconstruction | [Cross-event correlation using Sysmon ProcessGuid](../screenshots/03-siem-infrastructure/30-sysmon-cross-event-process-correlation.png) |
| Centralized network security monitoring | [Searchable firewall enforcement events in Splunk](../screenshots/03-siem-infrastructure/33-centralized-firewall-telemetry-validation.png) |

## Implementation Outcomes

- Established three distinct network security zones with documented firewall policies and tested access restrictions.
- Deployed the `corp.internal` Active Directory domain, five simulated employee identities and a domain-joined corporate workstation.
- Centralized Windows, Sysmon, Defender and pfSense security telemetry in Splunk.
- Validated searchable process, authentication, network, file, registry, DNS and PowerShell activity.
- Demonstrated cross-event process correlation and centralized visibility into blocked network connections.

The infrastructure provides the telemetry and security monitoring foundation for the project's adversary emulation, individual SPL detections and behavioral correlation alerts.

## Scope and Limitations

This is a controlled virtual enterprise lab rather than a production deployment. Validation demonstrates the documented traffic restrictions, event sources and tested activities, not exhaustive security coverage or production-scale reliability. Certificate-based TLS forwarding was configured; retained ingestion evidence does not independently establish TLS negotiation or certificate verification.
