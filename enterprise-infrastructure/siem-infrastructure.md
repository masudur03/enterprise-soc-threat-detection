# Centralized SIEM Infrastructure and Security Telemetry

## Overview

I deployed Splunk Enterprise as the centralized security monitoring platform for the enterprise lab. The objective was to collect security events from multiple systems, validate the availability of investigation-relevant fields, and establish reliable telemetry for controlled adversary emulation and SPL-based threat detection.

The environment integrates Windows event logs, Sysmon, Microsoft Defender and pfSense firewall logs. Validation was performed using normal system activity and controlled, benign test activity before developing the detection rules.

## SIEM Architecture

| Component | Configuration |
| --- | --- |
| SIEM server | `SIEM01` — Ubuntu Server, `10.10.20.10` |
| SIEM platform | Splunk Enterprise |
| Analyst workstation | `SOC-WS01` — `10.10.20.30` |
| Monitored Windows hosts | `DC01` and `WS01` |
| Windows log collection | Splunk Universal Forwarder |
| Endpoint monitoring | Microsoft Sysmon and native Windows event logging |
| Network monitoring | pfSense firewall logs (`FW01`) |
| Splunk receiving port | TCP 9997 |
| Splunk web interface | TCP 8000 |

Windows hosts forward events to SIEM01 across the corporate-to-SOC firewall boundary. The firewall permits the designated forwarding connection while restricting unnecessary access to the SOC network. The analyst workstation accesses the Splunk web interface from within the SOC subnet.

**Evidence:** [Network architecture](network-architecture.svg) · [Splunk Enterprise deployment](../screenshots/03-siem-infrastructure/19-splunk-enterprise-deployment.png) · [Network segmentation and firewall policies](network-infrastructure.md)

### SIEM Access and Transport Security

I configured certificate-based TLS for Splunk forwarding using a lab certificate authority and a server certificate. The intended design was to protect Windows telemetry in transit. The retained ingestion screenshots demonstrate successful delivery, but do not independently establish TLS negotiation or certificate verification; these properties should not be inferred from event arrival alone.

I also tested connectivity from the analyst workstation to SIEM01. TCP 8000 was reachable, while TCP 8089 (Splunk management API) was not reachable during testing. Because both systems reside on the same subnet, this test does not establish pfSense enforcement or identify the specific host-level control responsible.

![SIEM access validation from the analyst workstation](../screenshots/03-siem-infrastructure/18-siem-management-access-validation.png)

**Additional evidence:** [SOC ICMP segmentation](../screenshots/03-siem-infrastructure/16-soc-network-segmentation-validation.png) · [SOC TCP segmentation](../screenshots/03-siem-infrastructure/17-soc-tcp-segmentation-validation.png)

## Centralized Telemetry Integration

I separated telemetry into three indexes to organize security events by source family and simplify searches.

| Index | Data sources | Monitoring purpose |
| --- | --- | --- |
| `windows` | Security, System, Application, PowerShell Operational and Defender Operational | Authentication, process execution, script activity and antivirus events |
| `sysmon` | Microsoft-Windows-Sysmon/Operational | Detailed endpoint activity and process-level correlation |
| `network` | pfSense firewall logs (`pfsense:filterlog`) | Network traffic decisions and segmentation enforcement |

### Windows Event Ingestion

I validated Windows event forwarding from DC01 first, then confirmed that both DC01 and WS01 were reporting to the centralized SIEM. The following search grouped events by originating host, source and sourcetype:

```spl
index=windows
| stats count by host, source, sourcetype
| sort host source
```

The multi-host validation returned 11,133 events across the Security, System, Application and PowerShell Operational channels. A separate Defender test confirmed ingestion of antivirus events from WS01.

![Centralized Windows event ingestion from DC01 and WS01](../screenshots/03-siem-infrastructure/21-centralized-windows-telemetry-validation.png)

**Evidence:** [Initial DC01 telemetry validation](../screenshots/03-siem-infrastructure/20-dc01-windows-telemetry-validation.png)

### Sysmon Event Ingestion

I deployed Sysmon on DC01 and WS01 to supplement native Windows logging with detailed process and endpoint activity. I verified ingestion using:

```spl
index=sysmon
| stats count by host, source, sourcetype
```

The validation returned 345 Sysmon events: 108 from DC01 and 237 from WS01. These figures, like the Windows event counts above, represent the original validation search windows rather than cumulative project totals.

![Centralized Sysmon event ingestion](../screenshots/03-siem-infrastructure/22-centralized-sysmon-ingestion-validation.png)

## Security Telemetry Validation

Successful ingestion alone does not establish that telemetry is useful for detection. I performed targeted searches to confirm that relevant event types and fields were searchable in Splunk.

| Source | Event ID | Validated visibility | Evidence |
| --- | --- | --- | --- |
| Windows Security | 4688 | User, parent process, new process and command line | [Process creation](../screenshots/03-siem-infrastructure/24-windows-security-field-extraction.png) |
| Windows Security | 4625 | Failed logon, target account, logon type and status codes | [Failed authentication](../screenshots/03-siem-infrastructure/32-windows-failed-logon-validation.png) |
| Sysmon | 1 | Executable path, hashes and ProcessGuid | [Process metadata](../screenshots/03-siem-infrastructure/25-sysmon-advanced-field-extraction.png) |
| Sysmon | 3 | Process, user, source and destination IP, destination port and protocol | [Network connections](../screenshots/03-siem-infrastructure/26-sysmon-network-connection-validation.png) |
| Sysmon | 11 | Creating process, target filename and ProcessGuid | [File creation](../screenshots/03-siem-infrastructure/27-sysmon-file-creation-validation.png) |
| Sysmon | 13 | Registry target, value details and modifying process | [Registry modification](../screenshots/03-siem-infrastructure/28-sysmon-registry-modification-validation.png) |
| Sysmon | 22 | DNS query, status, results and originating process | [DNS queries](../screenshots/03-siem-infrastructure/29-sysmon-dns-query-validation.png) |
| PowerShell Operational | 4104 | Script block content and identifier | [Script block logging](../screenshots/03-siem-infrastructure/31-powershell-script-block-logging-validation.png) |
| Microsoft Defender Operational | 1116, 1117 | Threat detection and remediation | [EICAR validation](../screenshots/03-siem-infrastructure/23-defender-eicar-detection-remediation.png) |
| pfSense | Filterlog | Firewall action, interface, protocol, IP addresses and ports | [Firewall telemetry](../screenshots/03-siem-infrastructure/33-centralized-firewall-telemetry-validation.png) |

### Windows Process and Authentication Visibility

I confirmed that Windows Security process creation events included searchable command lines and parent process information. This provides context for distinguishing routine execution from activity that warrants investigation.

```spl
index=windows EventCode=4688 host=WS01 SubjectUserName="emily.carter"
| table _time host SubjectUserName ParentProcessName NewProcessName CommandLine
```

I also validated failed interactive logons on WS01. The search returned three events associated with `emily.carter`, logon type 2, and substatus `0xc000006a` (incorrect password). This establishes visibility into authentication failures, not evidence of a real brute-force attack.

### PowerShell Script Block Logging

I generated a benign web request and verified that PowerShell event 4104 contained the script content. This supplements process command-line telemetry by exposing the script blocks recorded by PowerShell.

```spl
index=windows host=WS01 EventCode=4104 ScriptBlockText="*Invoke-WebRequest*"
| table _time host ScriptBlockText ScriptBlockId
```

The search returned two script blocks containing requests to `https://example.com`.

![PowerShell script block logging validation](../screenshots/03-siem-infrastructure/31-powershell-script-block-logging-validation.png)

### Microsoft Defender Detection and Remediation

I used the harmless EICAR antivirus test file to validate the collection of Defender detection and remediation events. The search returned event 1116 (detection) and event 1117 (remediation), with the latter recording a successful quarantine action.

```spl
index=windows host=WS01 "EICAR"
```

![Microsoft Defender EICAR detection and remediation events](../screenshots/03-siem-infrastructure/23-defender-eicar-detection-remediation.png)

This test confirms visibility into the antivirus response workflow. It does not measure effectiveness against real malware.

## Cross-Event Process Correlation

To validate investigation readiness, I pivoted across Sysmon event types using a shared `ProcessGuid`. Unlike an executable name alone, the process identifier allows related events from a specific process instance to be associated.

I selected a PowerShell process running under the simulated finance employee account on WS01 and reconstructed its observed activity in chronological order.

```spl
index=sysmon host=WS01 ProcessGuid="{00b09740-c60d-6b0b-eb02-000000000e00}"
| table _time EventID User Image CommandLine DestinationIp TargetFilename QueryName
| sort 0 _time
```

| Observed time | Event ID | Activity |
| --- | --- | --- |
| 06:28:29 | 1 | PowerShell process creation |
| 06:28:29 | 11 | PowerShell policy test file creation |
| 06:28:39 | 22 | DNS query for `example.com` |
| 06:28:39 | 3 | Network connection to `104.20.23.154` |
| 06:30:44 | 11 | Creation of `SOC-Validation.exe` in the user's temporary directory |
| 06:34:00 | 11 | Additional PowerShell policy test file creation |
| 06:54:46 | 22 | Additional DNS query for `example.com` |

![Cross-event process correlation using Sysmon ProcessGuid](../screenshots/03-siem-infrastructure/30-sysmon-cross-event-process-correlation.png)

This validation demonstrates how an analyst can reconstruct endpoint activity from multiple event types rather than examining isolated logs. The observed file creation does not establish execution of that file, and the network connection does not establish data exfiltration. The activity was generated for telemetry validation.

## Centralized Firewall Monitoring

I integrated pfSense firewall telemetry and confirmed that key network fields were searchable in the `network` index. To validate both enforcement and SIEM visibility, I tested unauthorized access from WS01 to the SIEM server on TCP ports 22 and 8000.

```spl
index=network sourcetype="pfsense:filterlog" src_ip="10.10.10.20" dest_ip="10.10.20.10" action=block protocol=tcp dest_port IN (22,8000)
| table _time host interface action protocol src_ip dest_ip src_port dest_port
| sort - _time
```

The search returned ten blocked TCP events from FW01 on the corporate interface (`em1`). This confirmed that firewall enforcement events were not only recorded locally but also available in Splunk with structured network fields.

![Centralized firewall telemetry validation](../screenshots/03-siem-infrastructure/33-centralized-firewall-telemetry-validation.png)

## Implementation Outcomes

- Established centralized Windows, Sysmon, Defender and firewall telemetry in Splunk Enterprise.
- Verified multi-host ingestion from the domain controller and finance workstation.
- Validated searchable process, command-line, authentication, network, file, registry and DNS fields.
- Confirmed PowerShell script visibility and antivirus detection and remediation telemetry using benign tests.
- Reconstructed related endpoint activity using Sysmon ProcessGuid.
- Confirmed network security enforcement events were searchable in the SIEM.

These capabilities form the telemetry foundation for the project's individual SPL detections, behavioral correlation alerts and controlled adversary emulation. The validation establishes visibility for the documented events and hosts; it does not establish exhaustive event collection, production-scale performance, continuous availability or coverage of every possible attack technique.

---

[Network infrastructure](network-infrastructure.md) | [Identity infrastructure](identity-infrastructure.md) | [Infrastructure overview](README.md)
