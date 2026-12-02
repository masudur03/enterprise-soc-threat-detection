# MITRE ATT&CK Coverage

I mapped 11 behavior-specific Splunk detections to MITRE Enterprise ATT&CK using telemetry generated during controlled CALDERA Ransack emulation. The coverage focuses on Windows endpoint discovery, collection, and potential exfiltration using Sysmon process creation (Event ID 1) and PowerShell script block logging (Event ID 4104).

## Coverage Matrix

![Enterprise SOC ATT&CK detection coverage](attack-coverage-matrix.svg)

*Figure 1 — Windows detection coverage across Discovery, Collection, and Exfiltration.*

| Color | Interpretation | Mappings |
| --- | --- | ---: |
| Green | Validated behavior-specific detection pattern | 7 |
| Amber | Partial or indirect evidence requiring additional context | 4 |

Green does not indicate complete technique coverage or confirmed malicious execution. Unhighlighted parent techniques provide organizational context and are not counted as additional detections.

## Detection Mapping

| Detection | ATT&CK technique | Tactic | Observed behavior | Coverage |
| --- | --- | --- | --- | --- |
| [DET-001](../detections/DET-001.md) | T1005 — Data from Local System | Collection | Recursive PowerShell file enumeration | Partial |
| [DET-002](../detections/DET-002.md) | T1074.001 — Local Data Staging | Collection | PowerShell copying involving user directories | Partial |
| [DET-003](../detections/DET-003.md) | T1033 — System Owner/User Discovery | Discovery | Current-user discovery process patterns | Validated pattern |
| [DET-004](../detections/DET-004.md) | T1087.001 — Local Account | Discovery | PowerShell account enumeration | Validated pattern |
| [DET-005](../detections/DET-005.md) | T1057 — Process Discovery | Discovery | PowerShell process enumeration | Validated pattern |
| [DET-006](../detections/DET-006.md) | T1135 — Network Share Discovery | Discovery | Share enumeration command patterns | Validated pattern |
| [DET-007](../detections/DET-007.md) | T1018 — Remote System Discovery | Discovery | Domain controller discovery using nltest | Validated pattern |
| [DET-008](../detections/DET-008.md) | T1518.001 — Security Software Discovery | Discovery | AntivirusProduct query patterns | Validated pattern |
| [DET-009](../detections/DET-009.md) | T1069.001 — Local Groups | Discovery | Group Policy summary activity | Partial |
| [DET-010](../detections/DET-010.md) | T1560.001 — Archive via Utility | Collection | PowerShell Compress-Archive activity | Validated pattern |
| [DET-011](../detections/DET-011.md) | T1041 — Exfiltration Over C2 Channel | Exfiltration | PowerShell upload-related script pattern | Partial |

## Behavioral Correlation

The correlation alerts combine existing technique-specific signals on the same endpoint rather than introducing additional ATT&CK coverage.

| Alert | Technique mappings | Correlation requirement | Validation |
| --- | --- | --- | --- |
| [COR-001](../correlation-alerts/COR-001.md) — Suspicious Reconnaissance | T1033, T1087.001, T1057, T1135, T1018, T1518.001, T1069.001 | At least 3 distinct techniques in a 10-minute bucket | Historical and automated triggering |
| [COR-002](../correlation-alerts/COR-002.md) — Potential Data Collection and Staging | T1005, T1074.001, T1560.001 | All 3 techniques in a 30-minute bucket | Historical correlation; automated triggering not validated |
| [COR-003](../correlation-alerts/COR-003.md) — Potential Data Exfiltration | T1560.001, T1041 | Both techniques in a 10-minute bucket | Historical correlation; automated triggering not validated |

Archive via Utility is classified under Collection in Enterprise ATT&CK, even though archive activity also supports the exfiltration correlation alert. COR-001 uses post-access Discovery signals; its name does not imply coverage of the ATT&CK Reconnaissance tactic.

## ATT&CK Navigator

The [Navigator layer](attack-navigator-layer.json) preserves the technique mappings, Windows platform filter, colors, and detection-specific comments.

1. Download the JSON layer from this repository.
2. Open [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).
3. Select **Open Existing Layer** and upload the JSON file.
4. Review the highlighted techniques and their comments for detection context.

The exported layer targets Enterprise ATT&CK v20, Navigator 5.3.2, and layer format 4.5.

## Coverage Limitations

- File enumeration does not establish that file contents were collected; copying involving user directories provides only partial staging evidence.
- Win32_UserAccount may include domain accounts, and Group Policy summary activity is indirect evidence of local group discovery.
- Domain controller and antivirus discovery detections cover specific observed command patterns, not every implementation or successful execution.
- Archive detection covers Compress-Archive, not other utilities, and script block telemetry does not independently confirm archive creation.
- Upload-related script patterns do not independently establish successful transfer or C2 use. Supporting network and endpoint evidence is needed.
- Correlation uses fixed time buckets, which may miss related activity across bucket boundaries. Historical search validation is distinct from automated triggering.

The matrix represents the scope of this controlled lab exercise, not comprehensive enterprise-wide ATT&CK coverage or a production detection effectiveness score.

## Related Documentation

- [Adversary Emulation](../../adversary-emulation/README.md)
- [Individual Detections](../detections/)
- [Behavioral Correlation Alerts](../correlation-alerts/)
