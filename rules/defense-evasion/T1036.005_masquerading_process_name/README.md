# T1036.005 — System Process Running from Non-Standard Location

| Field | Value |
|-------|-------|
| **Technique** | [T1036.005](https://attack.mitre.org/techniques/T1036/005/) |
| **Tactic** | Defense Evasion |
| **Severity** | Critical |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 1 (process_creation) |

## Detection Logic

This rule detects processes with names identical to critical Windows system processes (`svchost.exe`, `lsass.exe`, `csrss.exe`, `wininit.exe`, `services.exe`, `winlogon.exe`, `smss.exe`) executing from any path other than `C:\Windows\System32\` or `C:\Windows\SysWOW64\`. Legitimate system processes always run from these canonical paths; any deviation is a near-certain indicator of masquerading malware.

The rule uses a filter to exclude System32 and SysWOW64 paths, then alerts on any remaining matches. This is a high-confidence detection with very low false positive rate.

**Key insight**: The `Image` field in Sysmon contains the full path, enabling precise path-based detection.

## Attack Scenario

An attacker names their malware `svchost.exe` and places it in `C:\Users\bob.wilson\AppData\Roaming\`, then executes it. To casual observers in Task Manager, it appears as a legitimate Windows service host process. The binary may even be packed with fake version information claiming to be from Microsoft.

Process Explorer would reveal the anomaly, but Sysmon's EventID 1 catches it automatically through the `Image` path validation in this rule.

## False Positives

- **Virtualization software**: Rarely, VMs or containers may run modified system processes from alternate paths. Identify specific paths and whitelist.
- **Symbolic links/junction points**: Unusual filesystem configurations might cause legitimate processes to appear from non-standard paths when resolved. Verify with `fsutil`.
- **Near-zero false positives expected**: This is one of the most reliable detection rules; any trigger warrants immediate investigation.

## Response Actions

1. **Treat as confirmed malicious** unless proven otherwise — the false positive rate is extremely low.
2. **Isolate the endpoint immediately**.
3. **Kill the masquerading process** and collect a memory dump before termination.
4. **Collect the binary** from the filesystem for malware analysis.
5. **Check process lineage** to determine how the malware was executed.
6. **Hunt for the same filename** in non-standard paths across all endpoints.
7. **Check persistence mechanisms** created by the masquerading process.

## References

- [MITRE ATT&CK T1036.005](https://attack.mitre.org/techniques/T1036/005/)
- [Microsoft Sysinternals Process Explorer](https://docs.microsoft.com/en-us/sysinternals/downloads/process-explorer)
- [SigmaHQ: System process anomaly](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_system_exe_anomaly.yml)
