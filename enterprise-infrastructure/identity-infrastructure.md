# Enterprise Identity Infrastructure and Security Auditing

## Overview

I deployed an Active Directory environment to simulate centralized enterprise identity management and provide realistic authentication and endpoint activity for security monitoring. The environment consists of a Windows Server 2022 domain controller and a domain-joined Windows 11 Enterprise workstation within the corporate network.

The objective was to establish a functional identity infrastructure, organize simulated employee accounts, and enable security auditing that supports threat detection and investigation in Splunk.

## Active Directory Architecture

| Component | Configuration |
| --- | --- |
| Active Directory domain | `corp.internal` |
| NetBIOS domain | `CORP` |
| Domain controller | `DC01` (`10.10.10.10`) |
| Corporate workstation | `WS01` (`10.10.10.20`) |
| Corporate subnet | `10.10.10.0/24` |
| Identity services | Active Directory Domain Services (AD DS) and DNS |

DC01 provides centralized directory services, domain authentication and internal DNS resolution. WS01 represents a finance employee's workstation and provides an endpoint for generating normal user activity and conducting controlled adversary emulation.

**Evidence:** [AD DS prerequisite validation](../screenshots/02-identity-infrastructure/10-ad-ds-prerequisite-validation.png) · [Network architecture](network-architecture.svg)

### DNS and Domain Controller Discovery

I validated the domain controller's DNS configuration by querying its hostname and the Active Directory LDAP service location (SRV) record.

| Validation | Observed result |
| --- | --- |
| `nslookup dc01.corp.internal` | Resolved to `10.10.10.10` |
| `nslookup -type=SRV _ldap._tcp.dc._msdcs.corp.internal` | Returned `dc01.corp.internal` as an LDAP service endpoint on port 389 |

These results confirmed that the domain controller's hostname and LDAP service discovery records were available. Correct DNS resolution is essential for domain discovery and authentication.

![Active Directory DNS validation](../screenshots/02-identity-infrastructure/11-active-directory-dns-validation.png)

## Organizational Units and Employee Provisioning

I created departmental organizational units (OUs) to model a corporate directory structure and provide logical boundaries for future policy administration. Five simulated employee accounts were provisioned and assigned to their respective departmental OUs.

| Department | Simulated employee | Account |
| --- | --- | --- |
| Finance | Emily Carter | `emily.carter` |
| Human Resources | James Wilson | `james.wilson` |
| IT | Daniel Lee | `daniel.lee` |
| Sales | Sarah Miller | `sarah.miller` |
| Management | Michael Brown | `michael.brown` |

Additional OUs were created for workstations and service accounts. These provide organizational containers for future expansion; their creation does not establish that service accounts or departmental security groups were deployed.

I verified account provisioning using PowerShell to inspect account names, enabled status and distinguished names. All five employee accounts were enabled and located in the intended departmental OUs.

![Active Directory employee provisioning](../screenshots/02-identity-infrastructure/13-active-directory-employee-provisioning.png)

**Evidence:** [Organizational unit structure](../screenshots/02-identity-infrastructure/12-active-directory-ou-structure.png)

The simulated identities provide user and departmental context for authentication monitoring, process attribution and adversary emulation. OUs organize directory objects and support policy administration; they are not, by themselves, access control boundaries.

## Windows Security Auditing

I configured security auditing to capture authentication, process execution, account administration and security policy activity. These audit categories provide the foundation for identifying suspicious behavior through centralized Windows event analysis.

The effective audit settings were verified using `auditpol /get /category:*`.

| Audit subcategory | Effective setting | Monitoring purpose |
| --- | --- | --- |
| Logon | Success and failure | Authentication activity and unsuccessful logon attempts |
| Logoff | Success | Session termination |
| Account Lockout | Failure | Logon failures associated with locked accounts |
| Special Logon | Success | Privileged logon activity |
| Process Creation | Success | Process execution monitoring |
| Audit Policy Change | Success and failure | Changes to security auditing |
| Security Group Management | Success and failure | Security group administration |
| User Account Management | Success and failure | User account lifecycle and administrative activity |
| Kerberos Service Ticket Operations | Success and failure | Kerberos service ticket activity |
| Kerberos Authentication Service | Success and failure | Kerberos authentication activity |
| Credential Validation | Success and failure | Credential validation activity |

![Effective Windows security audit policy](../screenshots/02-identity-infrastructure/14-security-audit-policy-validation.png)

The audit policy establishes logging configuration, not proof that every configured event type was generated or collected. Separate SIEM validation confirmed selected Windows Security events, including process creation (4688) and failed logon (4625).

**Evidence:** [Process creation and command-line visibility](../screenshots/03-siem-infrastructure/24-windows-security-field-extraction.png) · [Failed logon visibility](../screenshots/03-siem-infrastructure/32-windows-failed-logon-validation.png)

## Domain Workstation Authentication

I validated domain authentication by signing into WS01 using the simulated finance employee account `CORP\emily.carter` and inspecting the active user, workstation hostname and logon server.

| Command | Observed result |
| --- | --- |
| `whoami` | `corp\emily.carter` |
| `hostname` | `WS01` |
| `$env:LOGONSERVER` | `\\DC01` |

![Domain workstation authentication validation](../screenshots/02-identity-infrastructure/15-domain-workstation-authentication.png)

This confirmed that WS01 supported an authenticated domain user session associated with DC01, providing a realistic identity context for subsequent endpoint monitoring and controlled emulation.

## Implementation Outcomes

- Established a functional Active Directory domain with centralized authentication and internal DNS.
- Organized five simulated employee identities across departmental OUs and verified account placement.
- Configured and validated effective security audit settings for key authentication, process and administrative activities.
- Verified domain workstation authentication and selected identity-related telemetry in Splunk.

The identity environment is a deliberately scoped enterprise simulation, not a production Active Directory deployment. The validation evidence does not establish comprehensive privilege separation, auditing coverage across every host, or resistance to all identity-based attacks.

---

[Network infrastructure](network-infrastructure.md) | [Infrastructure overview](README.md) | [SIEM infrastructure](siem-infrastructure.md)
