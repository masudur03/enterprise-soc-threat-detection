# Detection Validation and Tuning

I evaluated the enterprise SOC detection system using controlled MITRE CALDERA Ransack and Thief emulation, manual PowerShell validation, and historical Splunk searches. The objective was to establish whether endpoint telemetry captured the expected behaviors, whether the SPL searches identified those behaviors, and whether scheduled correlation alerts could trigger automatically.

## Validation Methodology

1. Verify centralized telemetry and field extraction in Splunk.
2. Generate controlled activity on the domain-joined workstation (WS01) using CALDERA and manual tests.
3. Compare individual detection results with the expected behavior and operation records.
4. Evaluate correlation searches against historical events grouped by endpoint and time interval.
5. Verify saved alert configuration and inspect Triggered Alerts for automated execution evidence.
6. Review detection logic, refine output fields and document limitations.

The original Ransack exercise took place on November 30, 2026 (UTC). Additional manual validation and repeat emulation were performed on December 2, 2026. The end-to-end Thief operation was performed on December 3, 2026. All testing was conducted within the authorized lab environment.

## Telemetry Validation

| Telemetry | Validation focus | Role in detection |
| --- | --- | --- |
| Sysmon | Process creation (1), network connections (3), file creation (11), registry modifications (13), DNS queries (22) | Process context and supporting investigation evidence |
| PowerShell Operational | Script block logging (4104) | Collection, discovery, archive and upload-related detection patterns |
| Windows Security | Authentication and security audit events | Supporting identity and authentication visibility |
| pfSense | Centralized firewall logs | Supporting network and segmentation evidence |

The 11 individual detection searches and three correlation alerts use Sysmon process creation and/or PowerShell script block telemetry. The other sources support investigation and infrastructure validation rather than directly contributing to these correlation queries.

See [SIEM Infrastructure](../../enterprise-infrastructure/siem-infrastructure.md) for telemetry validation evidence.

## Individual Detection Validation

| Detection | Behavior | Validation status |
| --- | --- | --- |
| [DET-001](../detections/DET-001.md) | Recursive file enumeration | Pattern matched; refined and retested |
| [DET-002](../detections/DET-002.md) | Potential local data staging | Pattern matched |
| [DET-003](../detections/DET-003.md) | System owner/user discovery | Pattern matched; refined and retested |
| [DET-004](../detections/DET-004.md) | Account enumeration | Pattern matched; refined and retested |
| [DET-005](../detections/DET-005.md) | Process enumeration | Pattern matched |
| [DET-006](../detections/DET-006.md) | Network share discovery | Pattern matched |
| [DET-007](../detections/DET-007.md) | Domain controller discovery | Pattern matched |
| [DET-008](../detections/DET-008.md) | Antivirus product discovery | Pattern matched |
| [DET-009](../detections/DET-009.md) | Group Policy summary activity | Indirect discovery signal matched |
| [DET-010](../detections/DET-010.md) | Archive-related PowerShell activity | Pattern matched |
| [DET-011](../detections/DET-011.md) | Potential HTTP file upload | Pattern matched |

All 11 searches returned relevant behavior-specific telemetry during validation. They were saved as reports for analyst review and investigation pivots. A matching event does not independently establish malicious intent or successful execution.

## Detection Refinement

Following the initial implementation, I reviewed all 11 SPL searches for unnecessary environment-specific restrictions, consistent technique labeling, and useful analyst output fields.

| Detection | Original limitation | Refinement | Retest result |
| --- | --- | --- | --- |
| DET-001 | Search restricted to WS01 | Removed the hardcoded hostname filter | Four matching events on WS01 |
| DET-003 | ATT&CK technique absent from results | Added T1033 and included Technique in the output table | Two matching events on WS01 |
| DET-004 | Endpoint missing from results | Added host to the output table | Three matching events on WS01 |

The remaining eight detection searches were reviewed without modification. The changes improved portability and analyst context without redesigning the behavioral matching logic. DET-001 was not independently retested on other endpoints.

## Correlation and Automated Alert Validation

| Alert | Fixed interval | Distinct techniques required | Historical events / techniques | Automated triggering |
| --- | --- | ---: | --- | --- |
| [COR-001](../correlation-alerts/COR-001.md) — Suspicious Reconnaissance | 10 min | 3 | 7 / 6 | Confirmed |
| [COR-002](../correlation-alerts/COR-002.md) — Potential Data Collection and Staging | 30 min | 3 | 5 / 3 | Confirmed |
| [COR-003](../correlation-alerts/COR-003.md) — Potential Data Exfiltration | 10 min | 2 | 2 / 2 | Confirmed |

All three searches returned qualifying historical correlation results and were configured as scheduled Medium-severity alerts. Historical matching and saved alert configuration are separate from successful automated triggering.

During repeat emulation, COR-001 appeared in Triggered Alerts on December 2 at 07:52 UTC. Its associated 07:40–07:50 search window returned eight matching events across seven distinct technique labels on WS01, exceeding the threshold of three. The alert and its supporting results are documented in [COR-001](../correlation-alerts/COR-001.md#automated-alert-validation).

### End-to-End Validation — INC-001

The Thief operation on December 3, 2026, confirmed automated triggering of all three scheduled correlation alerts with the original logic and thresholds.

| Alert | Trigger time (UTC) | Status |
| --- | --- | --- |
| COR-001 | 09:22 | Confirmed |
| COR-002 | 09:32 | Confirmed |
| COR-003 | 09:32 | Confirmed |

![All three correlation alerts triggered](../../screenshots/08-incident-investigation/INC-001-03-multiple-correlation-alerts.png)

COR-001 returned six matching events and six distinct technique labels on WS01 in the 09:10–09:20 UTC window. Separate live result counts for COR-002 and COR-003 were not captured; the Triggered Alerts evidence establishes automated triggering. Endpoint and network analysis independently corroborated the associated activity, including successful archive transmission and recovery.

See [INC-001 investigation](../../incident-investigation/README.md) for the complete analysis.

## Troubleshooting: Missing Collection and Exfiltration Alerts

During the repeat Ransack exercise, COR-001 triggered but COR-002 and COR-003 did not. I initially considered correlation timing, search conditions and scheduled alert execution as possible explanations.

I removed the aggregation and technique-count threshold in a temporary diagnostic search to inspect the underlying behavioral signals. The recent results showed file enumeration but no matching staging behavior. A broader Copy-Item search returned a manual test event that did not contain the required `users` substring, exposing a limitation of the staging heuristic.

The repeat operation debrief also showed a failed staging-directory creation action. Subsequent file staging, archive creation and exfiltration actions were not executed in that operation. Consequently, the required behavioral signals were absent from the repeat emulation, explaining why the correlation conditions were not met.

I retained the original correlation thresholds rather than weakening them to manufacture a positive result. Historical results establish that both searches can return qualifying groups, but the failed exercise does not prove that their scheduled alert execution is fault-free. The underlying cause of the directory creation failure was not established. The subsequent Thief operation supplied the required behavioral signals and confirmed automated triggering without weakening the correlation thresholds.

## Known Limitations

- Coverage is limited to tested behavior patterns, not all implementations of the mapped ATT&CK techniques. See [MITRE ATT&CK Coverage](../mitre-attack/README.md).
- Legitimate administration, backup and inventory activity may match the searches. Risk labels are investigative priorities, not verdicts.
- Script block and process creation evidence does not independently establish successful file operations, command completion or data transfer. Corresponding Sysmon archive creation telemetry was not observed for DET-010.
- The staging heuristic can miss variable-based paths or copies outside user directories. Group Policy summary activity is only indirect evidence of local group discovery.
- Fixed time buckets can split related events across boundaries. Host-based aggregation can also combine unrelated activity and does not establish event order or a common process lineage.
- No production-scale false-positive rate, detection recall or performance benchmark was established.

## Future Improvements

- Expand negative testing and evaluate scheduled search windows, ingestion delays and alert latency across additional scenarios.
- Evaluate overlapping or rolling correlation windows and duplicate suppression before changing the current alert implementation.
- Refine staging detection with destination and file-event context; expand validation to additional endpoints and legitimate administrative activity.
- Corroborate potential exfiltration with network and file evidence rather than relying on script text alone.

## Conclusion

The project demonstrates centralized enterprise telemetry, 11 behavior-specific detection searches, three historically validated correlation alerts, and confirmed automated triggering of all three alerts during end-to-end emulation. The validation process distinguishes observed telemetry from inferred adversary behavior and documents the remaining gaps without overstating operational coverage.
