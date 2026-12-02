# Network Infrastructure and Security Segmentation

## Overview

I designed and deployed a segmented virtual enterprise network using VMware Workstation and pfSense to support centralized security monitoring and controlled adversary emulation. The objective was to separate corporate assets, security operations systems, and the external emulation environment while permitting only the network communication required for their respective roles.

The firewall serves as the routing and policy enforcement boundary between the three lab networks. This architecture provides a foundation for collecting network security telemetry, monitoring endpoint activity, and validating detection logic in an isolated environment.

## Network Architecture

<p align="center">
  <img src="network-architecture.svg" width="600" alt="Enterprise SOC network architecture">
</p>

| Network | VMware network | Subnet | pfSense interface | Gateway |
| --- | --- | --- | --- | --- |
| Corporate | VMnet2 | `10.10.10.0/24` | LAN (`em1`) | `10.10.10.1` |
| Security Operations | VMnet3 | `10.10.20.0/24` | SOC (`em2`) | `10.10.20.1` |
| External Lab | VMnet4 | `10.10.30.0/24` | EXTERNAL (`em3`) | `10.10.30.1` |
| WAN | VMnet8 (NAT) | `192.168.20.0/24` | WAN (`em0`) | Assigned upstream via DHCP |

The three internal lab networks use dedicated VMware virtual networks with VMware DHCP and host connections disabled. pfSense provides the Layer 3 boundary between these networks, while the WAN interface uses VMware NAT for upstream connectivity.

### System Placement

| Host | IP address | Role |
| --- | --- | --- |
| FW01 | `.1` on each lab subnet | pfSense routing, filtering and firewall logging |
| DC01 | `10.10.10.10` | Windows Server 2022 domain controller and DNS |
| WS01 | `10.10.10.20` | Windows 11 Enterprise finance workstation |
| SIEM01 | `10.10.20.10` | Ubuntu Server running Splunk Enterprise |
| SOC-WS01 | `10.10.20.30` | Windows 11 Enterprise analyst workstation |
| ATTACK01 | `10.10.30.50` | Kali Linux running MITRE CALDERA |

Separating the SIEM from corporate endpoints reduces unnecessary cross-network access to security monitoring infrastructure. The external lab segment provides a dedicated environment for controlled adversary emulation without placing the emulation server directly on the corporate network.

**Evidence:** [VMware network configuration](../screenshots/01-infrastructure/01-virtual-network-configuration.png) · [pfSense interface configuration](../screenshots/01-infrastructure/02-pfsense-interface-configuration.png) · [Interface assignments](../screenshots/01-infrastructure/04-firewall-interface-assignments.png)

## Firewall Policy Design

I replaced the default unrestricted LAN access rules with explicit, purpose-specific firewall policies. Network aliases were created to make the rules easier to maintain and review.

| Alias | Network |
| --- | --- |
| `CORP_NET` | `10.10.10.0/24` |
| `SOC_NET` | `10.10.20.0/24` |
| `EXTERNAL_NET` | `10.10.30.0/24` |
| `PRIVATE_NETS` | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` |

**Evidence:** [Firewall network aliases](../screenshots/01-infrastructure/05-firewall-network-aliases.png)

### Corporate Network

The corporate policy permits endpoint log forwarding to the SIEM while restricting other unauthorized routed access to private networks.

| Traffic | Protocol / port | Policy |
| --- | --- | --- |
| Corporate hosts → SIEM01 | TCP 9997 | Allow Splunk log forwarding |
| Corporate hosts → pfSense LAN address | TCP/UDP 53 | Allow DNS |
| Corporate hosts → pfSense LAN address | UDP 123 | Allow NTP |
| Corporate hosts → private networks | IPv4, any protocol | Block unauthorized traffic and log |
| Corporate hosts → non-private destinations | TCP, `WEB_PORTS` alias | Allow designated outbound web traffic |
| Other unmatched traffic | — | Default deny |

The Splunk forwarding exception precedes the private-network block so required security telemetry can cross the network boundary. The pfSense anti-lockout management rule was retained, and the default unrestricted IPv4 and IPv6 LAN pass rules were disabled.

![Corporate firewall policy](../screenshots/01-infrastructure/06-lan-firewall-policy.png)

### Security Operations Network

The SOC network policy permits DNS and NTP to its pfSense interface and designated outbound web traffic. Unauthorized routed access to private networks is blocked and logged. This limits unnecessary connections initiated from the SIEM network toward corporate and external lab systems.

| Traffic | Protocol / port | Policy |
| --- | --- | --- |
| SOC hosts → pfSense SOC address | TCP/UDP 53 | Allow DNS |
| SOC hosts → pfSense SOC address | UDP 123 | Allow NTP |
| SOC hosts → private networks | IPv4, any protocol | Block unauthorized traffic and log |
| SOC hosts → non-private destinations | TCP, `WEB_PORTS` alias | Allow designated outbound web traffic |
| Other unmatched traffic | — | Default deny |

**Evidence:** [SOC firewall policy](../screenshots/01-infrastructure/08-soc-firewall-rules.png)

### External Lab Network

The initial external network policy explicitly denied IPv4 and IPv6 traffic entering pfSense from the EXTERNAL interface. This established a restrictive baseline before controlled CALDERA testing. The architecture includes controlled emulation connectivity; the baseline screenshot does not establish the exact later exceptions.

**Evidence:** [External baseline firewall policy](../screenshots/01-infrastructure/09-external-firewall-rules.png)

## Security Control Validation

I validated connectivity before hardening the firewall and then generated controlled ICMP and TCP traffic to confirm that the configured restrictions were enforced.

| Test | Destination | Observed result |
| --- | --- | --- |
| WS01 initial gateway connectivity | `10.10.10.1` | Successful ICMP replies |
| WS01 initial internet connectivity | `8.8.8.8` | Successful ICMP replies before hardening |
| WS01 initial DNS resolution | `microsoft.com` | Successful resolution through pfSense |
| WS01 post-hardening ICMP | `8.8.8.8` | Blocked by default-deny rule |
| WS01 cross-network ICMP | `10.10.20.1`, `10.10.30.1`, `192.168.20.2` | Blocked by corporate private-network rule |
| SIEM01 cross-network ICMP | `10.10.10.10`, `10.10.10.20`, `10.10.30.1` | Blocked by SOC private-network rule |
| SIEM01 → DC01 | TCP 389 and 445 | LDAP and SMB connection attempts blocked |
| SIEM01 → WS01 | TCP 445 | SMB connection attempts blocked |
| WS01 → SIEM01 | TCP 22 and 8000 | Connection attempts blocked and visible in Splunk |
| SOC-WS01 → SIEM01 | TCP 8000 | Connection successful |
| SOC-WS01 → SIEM01 | TCP 8089 | Connection unsuccessful |

![Corporate firewall enforcement validation](../screenshots/01-infrastructure/07-lan-firewall-enforcement-validation.png)

The blocked traffic records demonstrate actual firewall enforcement rather than relying solely on policy configuration. The failed TCP 8089 test establishes that the management port was not reachable from the analyst workstation during testing; it does not independently establish which host control caused the failure. Because both SOC systems share a subnet, their direct traffic is not routed through pfSense.

**Additional evidence:** [Initial workstation connectivity](../screenshots/01-infrastructure/03-workstation-network-validation.png) · [SOC ICMP validation](../screenshots/03-siem-infrastructure/16-soc-network-segmentation-validation.png) · [SOC TCP validation](../screenshots/03-siem-infrastructure/17-soc-tcp-segmentation-validation.png) · [SIEM access validation](../screenshots/03-siem-infrastructure/18-siem-management-access-validation.png)

## Centralized Firewall Telemetry

Firewall logs were forwarded to Splunk Enterprise to make network enforcement events available for SOC monitoring and investigation. I validated ingestion using the `network` index and `pfsense:filterlog` sourcetype, with extracted fields for interfaces, actions, protocols, source and destination IP addresses, and ports.

The following SPL search was used to validate blocked SSH and Splunk web access attempts from WS01 to SIEM01:

```spl
index=network sourcetype="pfsense:filterlog" src_ip="10.10.10.20" dest_ip="10.10.20.10" action=block protocol=tcp dest_port IN (22,8000)
| table _time host interface action protocol src_ip dest_ip src_port dest_port
| sort - _time
```

The validation returned 10 blocked TCP events on FW01's corporate interface (`em1`), confirming that the firewall enforcement activity was searchable in the SIEM.

![Centralized firewall telemetry validation](../screenshots/03-siem-infrastructure/33-centralized-firewall-telemetry-validation.png)

## Outcome and Scope

The completed network infrastructure provides three distinct security zones, explicit inter-network firewall policies, controlled access to the SIEM, and centralized visibility into blocked network activity. These controls support the subsequent identity infrastructure, endpoint monitoring, adversary emulation, and threat detection components of the project.

Validation was performed in a controlled virtual lab. The tests establish enforcement for the documented traffic flows; they do not establish exhaustive isolation, same-subnet filtering, or production-grade security assurance.

[Back to infrastructure overview](README.md)
