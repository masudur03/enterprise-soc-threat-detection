# Security Incident Investigation & Response

## INC-001 — Finance Workstation Compromise and Data Exfiltration

## 1. Incident Overview

On December 3, 2026, the SOC identified suspicious reconnaissance activity originating from a Finance department workstation. Subsequent correlation alerts indicated potential data collection, staging, and exfiltration.

An investigation was conducted using endpoint telemetry, firewall logs, and network packet captures to reconstruct the attack chain, identify the scope of compromise, and assess the impact of the incident.

The investigation confirmed successful exfiltration of three financial and payroll documents, which were subsequently recovered from captured network traffic.

This investigation was conducted as an authorized, assumed-compromise adversary emulation using MITRE CALDERA within the enterprise lab environment. The agent was intentionally deployed, firewall communication was explicitly permitted, and synthetic documents were used throughout the exercise.

| Incident Attribute | Details |
|---|---|
| Incident ID | INC-001 |
| Incident Date | December 3, 2026 |
| Severity | High |
| Affected Endpoint | WS01 |
| Affected Account | `CORP\emily.carter` |
| Department | Finance |
| Incident Classification | Data Exfiltration |
| Investigation Status | Completed |

### Professional Incident Report

[View Full Incident Report (PDF)](./INC-001-Incident-Report.pdf)

### Investigation Objectives

- Investigate triggered security alerts.
- Reconstruct suspicious process activity and adversary behavior.
- Identify indicators of compromise.
- Correlate endpoint and network telemetry.
- Verify successful data exfiltration.
- Recover transmitted documents from network traffic.
- Determine incident scope and impact.
- Develop containment, eradication, and recovery recommendations.

---

## 2. Evidence Acquisition and Preservation

Relevant endpoint and network artifacts were collected and preserved on a dedicated SOC investigation workstation.

| Evidence | Investigative Purpose |
|---|---|
| Windows Security Logs | Authentication and account activity |
| Windows System Logs | Operating system and service activity |
| PowerShell Operational Logs | Script execution analysis |
| Sysmon Operational Logs | Process, file, and network activity |
| Windows Defender Logs | Endpoint security activity |
| pfSense Firewall Logs | Network traffic correlation |
| Network Packet Capture | Network forensic analysis and file recovery |
| Post-Incident Virtual Disk Copy | Preservation of endpoint disk state |

SHA-256 hashes were recorded to establish evidence integrity. Exported Windows event logs and the virtual disk copy were verified following transfer to the investigation workstation.

Preserved evidence was maintained separately from derived analysis artifacts.

The virtual disk copy was retained but was not subjected to filesystem forensic analysis, as the endpoint and network evidence was sufficient for the defined investigation scope.

---

## 3. Alert Triage

### Initial Detection

The investigation began with the **COR-001 — Suspicious Reconnaissance** correlation alert in Splunk.

![Triggered Alert](../screenshots/08-incident-investigation/INC-001-01-triggered-alert.png)

Reviewing the alert results identified six distinct discovery techniques associated with WS01 within a ten-minute correlation window.

| MITRE ATT&CK ID | Technique |
|---|---|
| T1033 | System Owner/User Discovery |
| T1087.001 | Local Account Discovery |
| T1135 | Network Share Discovery |
| T1057 | Process Discovery |
| T1518.001 | Security Software Discovery |
| T1018 | Remote System Discovery |

![Alert Triage](../screenshots/08-incident-investigation/INC-001-02-alert-triage.png)

### Correlated Security Alerts

Two additional correlation alerts were subsequently generated for the same endpoint.

| Alert | Description | Trigger Time (UTC) |
|---|---|---|
| COR-001 | Suspicious Reconnaissance | 09:22 |
| COR-002 | Potential Data Collection and Staging | 09:32 |
| COR-003 | Potential Data Exfiltration | 09:32 |

![Multiple Correlation Alerts](../screenshots/08-incident-investigation/INC-001-03-multiple-correlation-alerts.png)

The progression from reconnaissance to potential collection and exfiltration increased concern regarding the affected workstation.

Although the alerts indicated suspicious behavior, additional investigation was required to determine whether the observed activities were successful.

---

## 4. Endpoint Investigation

### 4.1 Suspicious Process Identification

Using the discovery techniques identified during alert triage, the investigation focused on system owner and user discovery activity.

Sysmon Event ID 1 revealed a PowerShell process executing a user discovery command under `CORP\emily.carter`.

The process was launched by an executable located at:

```text
C:\Caldera\ag.exe
```

The command also included the `ExecutionPolicy Bypass` argument.

![Initial Process Identification](../screenshots/08-incident-investigation/INC-001-04-initial-process-identification.png)

The identified parent executable became the primary investigative pivot.

### 4.2 Process Ancestry Analysis

The investigation expanded to identify additional child processes originating from the suspicious executable.

```spl
index=sysmon EventCode=1 host="WS01"
ParentImage="*ag.exe*"
earliest="12/03/2026:09:10:00"
latest="12/03/2026:09:20:00"
| table _time User Image CommandLine ProcessId ParentImage ParentProcessId ProcessGuid ParentProcessGuid
| sort + _time
```

Eight PowerShell process creation events were identified within the initial correlation window.

Examination of their `ParentProcessGuid` values confirmed that all eight processes originated from the same executable instance.

![Parent Process Pivot](../screenshots/08-incident-investigation/INC-001-05-parent-process-pivot.png)

Using the common parent process GUID allowed the investigation to distinguish the relevant process instance from other executions of the same executable.

### 4.3 Originating Executable Analysis

The identified `ParentProcessGuid` was used to locate the original process creation event by searching the corresponding `ProcessGuid` field.

| Attribute | Observed Value |
|---|---|
| Executable | `C:\Caldera\ag.exe` |
| Process ID | 5032 |
| Parent Process | `powershell.exe` |
| Parent Process ID | 1560 |
| User | `CORP\emily.carter` |
| Integrity Level | Medium |
| Configured C2 Address | `10.10.30.50` |
| Configured C2 Port | 8888 |
| Protocol | HTTP |

![Originating Process Analysis](../screenshots/08-incident-investigation/INC-001-06-originating-process-analysis.png)

The executable's command line revealed its configured C2 destination. Its SHA-256 hash was also recorded for subsequent enterprise-wide threat hunting.

![Executable Hash Identification](../screenshots/08-incident-investigation/INC-001-07-executable-hash-identification.png)

### 4.4 Suspicious Activity Reconstruction

The investigation window was expanded using the identified parent process GUID to reconstruct the complete sequence of associated command execution.

A total of 15 PowerShell process creation events were identified.

![Process Activity Reconstruction - Part 1](../screenshots/08-incident-investigation/INC-001-08a-process-activity-reconstruction.png)

The initial activity consisted of system, account, process, network share, and security software discovery.

Subsequent commands revealed file enumeration, document collection, archive creation, and an attempted HTTP upload.

![Process Activity Reconstruction - Part 2](../screenshots/08-incident-investigation/INC-001-08b-process-activity-reconstruction.png)

Following the upload command, additional PowerShell activity indicated attempts to remove the ZIP archive and temporary staging directory.

![Process Activity Reconstruction - Part 3](../screenshots/08-incident-investigation/INC-001-08c-process-activity-reconstruction.png)

### Reconstructed Activity Timeline

All timestamps are recorded in UTC.

| Time | Observed Activity |
|---|---|
| 09:13:39 | User discovery |
| 09:14:40 | Local account discovery |
| 09:15:31 | Network share discovery |
| 09:16:20 | Process discovery |
| 09:17:19 | Security software discovery attempt |
| 09:17:56 | Domain controller discovery |
| 09:18:42 | Staging directory creation command |
| 09:19:32 | Recursive file enumeration |
| 09:20:15 | Quarterly financial report copy command |
| 09:20:49 | Finance report copy command |
| 09:21:35 | Employee payroll document copy command |
| 09:22:33 | Archive compression command |
| 09:23:19 | HTTP file upload command |
| 09:24:15 | Attempted archive deletion |
| 09:24:17 | Attempted staging directory deletion |

The process creation records established the observed command execution sequence. However, additional evidence was required to determine whether the commands achieved their intended objectives.

### 4.5 PowerShell Script Block Analysis

Sysmon Event ID 11 telemetry was examined to identify corresponding file creation events. No matching records were identified for the staging directory or archive.

The investigation subsequently pivoted to PowerShell Script Block Logging (Event ID 4104).

Searches were refined using keywords identified during process analysis, including:

- `Copy-Item`
- `Compress-Archive`
- `staged.zip`
- `Remove-Item`

Seven relevant script block events corroborated the file collection, compression, upload, and cleanup commands.

![PowerShell Script Block Analysis](../screenshots/08-incident-investigation/INC-001-09-powershell-scriptblock-analysis.png)

Analysis of the upload script identified the use of the `System.Net.Http` library and the `PostAsync` method.

The intended upload destination was:

```text
http://10.10.30.50:8888/file/upload
```

This matched the C2 destination previously identified during originating process analysis.

The endpoint telemetry established the intended upload behavior but did not independently confirm successful data transfer.

---

## 5. Network Investigation

### 5.1 Firewall Traffic Correlation

Sysmon Event ID 3 telemetry did not contain matching network connection records during the incident window.

To establish whether communication with the identified destination occurred, the investigation pivoted to centralized pfSense firewall telemetry.

A permitted network event was identified at the same second as the PowerShell upload activity.

| Attribute | Observed Value |
|---|---|
| Timestamp (UTC) | 09:23:19 |
| Source IP | `10.10.10.20` |
| Source Port | 50125 |
| Destination IP | `10.10.30.50` |
| Destination Port | 8888 |
| Protocol | TCP |
| Firewall Action | Pass |

![Firewall Traffic Correlation](../screenshots/08-incident-investigation/INC-001-10-firewall-traffic-correlation.png)

The firewall event corroborated the endpoint findings by establishing that traffic toward the intended C2 destination was permitted.

However, the firewall action alone did not establish successful file transfer.

### 5.2 C2 Communication Analysis

The preserved packet capture was analyzed using Wireshark to investigate communication between WS01 and the identified C2 server.

HTTP requests involving the destination were isolated using the following display filter:

```wireshark
ip.addr == 10.10.30.50 && http.request
```

Recurring `POST /beacon` requests were identified, consistent with ongoing C2 communication.

![C2 Communication Discovery](../screenshots/08-incident-investigation/INC-001-11-c2-communication-discovery.png)

### 5.3 Exfiltration Request Identification

Reviewing the HTTP requests revealed a request to `/file/upload`, matching the destination identified during PowerShell script analysis.

| Attribute | Observed Value |
|---|---|
| Packet Number | 2714 |
| Timestamp (UTC) | 09:23:19.471 |
| HTTP Method | POST |
| Request URI | `/file/upload` |
| Source IP | `10.10.10.20` |
| Destination IP | `10.10.30.50` |

![File Upload Identification](../screenshots/08-incident-investigation/INC-001-12-file-upload-identification.png)

The identified request was selected for TCP stream analysis.

### 5.4 TCP Stream Analysis

Using Wireshark's Follow TCP Stream functionality, the investigation isolated TCP stream 45.

The packet sequence revealed the TCP connection establishment, HTTP upload request, server responses, and subsequent connection termination.

![TCP Stream Packet Analysis](../screenshots/08-incident-investigation/INC-001-13-tcp-stream-analysis.png)

Examination of the reassembled TCP stream identified a multipart HTTP request containing a ZIP archive named `staged.zip`.

The archive contained visible filename entries corresponding to the documents previously identified during endpoint investigation.

The receiving server returned an HTTP `200 OK` response following transmission.

![TCP Stream Payload Analysis](../screenshots/08-incident-investigation/INC-001-14-tcp-stream-payload-analysis.png)

| Transfer Attribute | Observed Value |
|---|---|
| TCP Stream | 45 |
| Source Port | 50125 |
| Destination Port | 8888 |
| HTTP Method | POST |
| Content Type | multipart/form-data |
| HTTP Request Body Size | 1,019 bytes |
| Uploaded Filename | `staged.zip` |
| Server Response | HTTP 200 OK |

The captured request payload and successful HTTP response established successful archive transmission and application-level acceptance.

### 5.5 Cross-Source Evidence Correlation

| Evidence Source | Timestamp (UTC) | Finding |
|---|---|---|
| Sysmon Event ID 1 | 09:23:19.199 | PowerShell upload process created |
| PowerShell Event ID 4104 | 09:23:19.329 | HTTP upload script recorded |
| pfSense | 09:23:19 | Traffic to C2 destination permitted |
| Wireshark | 09:23:19.471 | HTTP file upload request observed |

The alignment of endpoint, firewall, and packet-level evidence provided strong corroboration of the exfiltration activity.

---

## 6. Network Forensics and File Recovery

### 6.1 HTTP Object Recovery

To independently verify the transmitted data, the HTTP request body associated with packet 2714 was exported using Wireshark's HTTP object export functionality.

The exported artifact was preserved as:

```text
INC-001-upload-body.bin
```

The exported object contained 1,019 bytes of multipart HTTP data, including the ZIP archive and surrounding request body metadata.

### 6.2 Manual File Carving

Hexadecimal inspection using PowerShell identified the ZIP signatures within the exported HTTP body.

| Signature | Hexadecimal Value | Offset |
|---|---|---|
| ZIP Local File Header | `50 4B 03 04` | `0xB8` |
| ZIP End of Central Directory | `50 4B 05 06` | `0x3B9` |

The complete ZIP archive was recovered by extracting decimal byte offsets 184 through 974, excluding the surrounding multipart metadata.

```powershell
$bytes = [System.IO.File]::ReadAllBytes("$PWD\INC-001-upload-body.bin")

$zip = [byte[]]$bytes[184..974]

[System.IO.File]::WriteAllBytes("$PWD\staged-recovered.zip", $zip)
```

The recovered archive measured 791 bytes.

SHA-256 hashes were calculated for the exported HTTP body and recovered archive to establish evidence integrity baselines.

![ZIP File Carving](../screenshots/08-incident-investigation/INC-001-15-zip-file-carving.png)

### 6.3 Recovered Documents

The recovered ZIP archive was successfully extracted using PowerShell.

The following documents were recovered:

| Document | Classification |
|---|---|
| `Quarterly_Financial_Report.txt` | Confidential — Financial |
| `Finance-report.txt` | Confidential — Financial |
| `employee-payroll.txt` | Confidential — Personnel |

![Exfiltrated File Recovery](../screenshots/08-incident-investigation/INC-001-16-exfiltered-file-recovery.png)

The recovered filenames matched those identified during endpoint investigation.

Successful recovery and extraction of the transmitted archive provided direct evidence of data exfiltration and corroborated the collection and compression activity despite the missing Sysmon file creation records.

---

## 7. Threat Hunting and Scope Assessment

### 7.1 Hash-Based Threat Hunting

Following confirmation of successful exfiltration, an enterprise-wide threat hunt was conducted to determine whether the identified executable had been observed on other monitored endpoints.

An initial filename-based search produced an unrelated match involving `Defrag.exe` on DC01.

To eliminate ambiguous filename matches and identify the executable regardless of its filename or storage location, the investigation pivoted to its SHA-256 hash.

```spl
index=sysmon EventCode=1
Hashes="*4854484A90704CFF48D94F6F55238D965F4820803A674D8A46959866420FC607*"
| table _time host User Image ProcessGuid Hashes
| sort + _time
```

The search was conducted across all available process creation telemetry.

![Hash-Based Threat Hunting](../screenshots/08-incident-investigation/INC-001-17-hash-based-threat-hunting.png)

Three matching executions were identified, all originating from WS01.

The executions on November 30 and December 2 were associated with previous controlled emulation testing. The December 3 execution corresponded to the agent instance associated with INC-001.

Historical executions were included to assess the broader presence of the identified binary but were excluded from the incident-specific timeline.

No matching binary executions were identified on other monitored endpoints.

### 7.2 Network-Based Threat Hunting

A separate enterprise-wide search was conducted using the identified C2 destination IP address.

The search was intentionally not restricted by source IP or destination port, allowing identification of traffic directed toward the C2 server from other monitored network sources.

```spl
index=network dest_ip="10.10.30.50"
earliest="12/03/2026:09:10:00"
| stats count by src_ip dest_ip dest_port action
```

![Network Scope Assessment](../screenshots/08-incident-investigation/INC-001-18-network-scope-assessment.png)

WS01 was the only source observed communicating toward the identified C2 destination in the available firewall telemetry during the investigation period.

The combined endpoint and network findings supported a compromise limited to WS01 within the available telemetry coverage.

---

## 8. Indicators of Compromise

### Host-Based Indicators

| Indicator | Value |
|---|---|
| Executable | `ag.exe` |
| Executable Path | `C:\Caldera\ag.exe` |
| SHA-256 | `4854484A90704CFF48D94F6F55238D965F4820803A674D8A46959866420FC607` |
| Staging Directory | `C:\Users\emily.carter\AppData\Local\Temp\staged` |
| Archive | `staged.zip` |

### Network-Based Indicators

| Indicator | Value |
|---|---|
| C2 IP Address | `10.10.30.50` |
| C2 Port | TCP 8888 |
| Application Protocol | HTTP |
| Beacon URI | `/beacon` |
| Upload URI | `/file/upload` |
| Beacon User-Agent | `Go-http-client/1.1` |

### Behavioral Indicators

- Repeated PowerShell execution originating from a common parent executable.
- PowerShell execution with `ExecutionPolicy Bypass`.
- Multiple discovery commands within a short period.
- Recursive enumeration and collection of financial documents.
- Compression of collected data into a temporary archive.
- HTTP multipart file upload to the C2 destination.
- Attempted removal of staged artifacts following transmission.

---

## 9. MITRE ATT&CK Mapping

| Tactic | Technique | Technique ID |
|---|---|---|
| Execution | PowerShell | T1059.001 |
| Discovery | System Owner/User Discovery | T1033 |
| Discovery | Local Account Discovery | T1087.001 |
| Discovery | Network Share Discovery | T1135 |
| Discovery | Process Discovery | T1057 |
| Discovery | Security Software Discovery | T1518.001 |
| Discovery | Remote System Discovery | T1018 |
| Discovery | File and Directory Discovery | T1083 |
| Collection | Data from Local System | T1005 |
| Collection | Local Data Staging | T1074.001 |
| Collection | Archive via Utility | T1560.001 |
| Command and Control | Web Protocols | T1071.001 |
| Exfiltration | Exfiltration Over C2 Channel | T1041 |
| Defense Evasion | File Deletion | T1070.004 |

These mappings describe observed or attempted adversary behaviors rather than successful completion of every operation.

---

## 10. Incident Findings and Impact

### Confirmed Findings

| Finding | Assessment |
|---|---|
| Affected Endpoint | WS01 |
| Affected Account | `CORP\emily.carter` |
| First Observed Incident Activity | 09:13:39 UTC |
| Last Observed Adversary Command | 09:24:17 UTC |
| C2 Communication | Confirmed |
| Data Exfiltration | Confirmed |
| Transmitted Archive Size | 791 bytes |
| Recovered Documents | 3 |
| Additional Affected Endpoints | None identified |
| Final Incident Severity | High |

### Security Impact

| Security Principle | Impact |
|---|---|
| Confidentiality | Compromised through successful document exfiltration |
| Integrity | No confirmed modification or destruction of original documents |
| Availability | No confirmed disruption to systems or services |

The incident was classified as High severity following confirmation of successful data exfiltration.

### Investigation Limitations

- Initial access and executable delivery were outside the defined investigation scope.
- Incident-specific Sysmon Event ID 3 network connection records were unavailable.
- Sysmon Event ID 11 did not contain matching staged file creation records.
- Successful deletion of the archive and staging directory was not independently verified.
- Memory and detailed filesystem forensic analysis were not performed.
- Targeted threat hunting could not conclusively exclude other activity outside available telemetry.
- Server-side storage of the transmitted archive was not independently verified.

Alternative telemetry and successful network forensic recovery provided sufficient evidence to establish the primary incident findings.

---

## 11. Incident Response Recommendations

The following actions represent recommended response measures rather than remediation performed during the exercise.

### Containment

- Isolate WS01 from the corporate network.
- Block communication with the identified C2 destination.
- Temporarily restrict the affected user account.
- Preserve relevant forensic evidence.
- Notify appropriate security, IT, and Finance stakeholders.

### Eradication

- Restore or reimage the affected workstation using a verified, known-good backup.
- Reset affected user credentials and revoke active sessions where applicable.
- Block the identified executable hash using endpoint security controls.
- Assess potential persistence mechanisms before restoring normal operations.

### Recovery

- Apply applicable security updates.
- Validate endpoint protection and logging configurations.
- Perform security scans before reconnecting WS01.
- Restore legitimate user access following security validation.
- Monitor the endpoint for recurring suspicious activity.

### Lessons Learned

| Observation | Recommended Improvement |
|---|---|
| Missing network connection telemetry | Review Sysmon Event ID 3 coverage |
| Missing staged file creation records | Review Sysmon Event ID 11 filtering |
| Successful document exfiltration | Evaluate data loss prevention controls |
| Suspicious executable activity | Evaluate application control policies |
| Observed C2 communication | Strengthen C2 detection and evaluate outbound traffic controls |
| Correlation alert latency | Review detection scheduling and operational requirements |

---

## 12. Investigation Tools

| Tool | Application |
|---|---|
| Splunk Enterprise | Alert triage, endpoint investigation, log correlation, and threat hunting |
| Sysmon | Endpoint process telemetry |
| PowerShell Script Block Logging | Script execution analysis |
| pfSense | Firewall traffic investigation |
| Wireshark | Network forensic analysis and HTTP object recovery |
| PowerShell | Hexadecimal inspection, file carving, hashing, and archive extraction |

---

## 13. Conclusion

The investigation successfully reconstructed the adversary's activity from initial reconnaissance through data collection, staging, exfiltration, and attempted cleanup.

Correlation of endpoint telemetry, firewall logs, and network packet captures established successful transmission of three financial and payroll documents.

Manual file carving enabled recovery and extraction of the transmitted archive, providing direct forensic evidence of the compromised data.

Enterprise-wide threat hunting identified no additional affected endpoints within the available telemetry.

The investigation was completed with documented findings, indicators of compromise, impact assessment, evidence integrity records, and recommended incident response actions.

### Full Professional Incident Report

The complete report provides additional technical analysis, evidence documentation, timeline reconstruction, investigation limitations, and incident response recommendations.

[**Download INC-001 — Professional Incident Report (PDF)**](./INC-001-Incident-Report.pdf)

---

[Return to Main Project](../README.md)
