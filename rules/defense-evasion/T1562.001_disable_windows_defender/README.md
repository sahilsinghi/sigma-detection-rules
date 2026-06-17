# T1562.001 — Windows Defender Disabled via PowerShell

| Field | Value |
|-------|-------|
| **Technique** | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) |
| **Tactic** | Defense Evasion |
| **Severity** | High |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 1 (process_creation) |

## Detection Logic

This rule detects PowerShell commands that disable Windows Defender security features using `Set-MpPreference` and `Add-MpPreference` cmdlets. Key indicators include disabling real-time monitoring (`-DisableRealtimeMonitoring $true`), IOAV protection (`-DisableIOAVProtection`), behavior monitoring, script scanning, or adding exclusion paths. Attackers routinely disable Defender as a precursor to deploying malware that would otherwise be detected and quarantined.

The rule detects these specific command strings in the `CommandLine` field. PowerShell command logging must be enabled (Sysmon EventID 1 or Windows Security 4688 with process command line auditing) for this to work.

## Attack Scenario

Following initial access and privilege escalation to SYSTEM, an attacker disables Windows Defender before deploying their main implant to avoid detection:

```powershell
powershell.exe -ExecutionPolicy Bypass -Command "
  Set-MpPreference -DisableRealtimeMonitoring $true;
  Set-MpPreference -DisableIOAVProtection $true;
  Add-MpPreference -ExclusionPath 'C:\Users\Public'
"
```

This ensures that files in `C:\Users\Public` are not scanned, and real-time protection is turned off, allowing malware to execute and persist without being quarantined.

## False Positives

- **Red team/penetration testing**: Authorized testing activities may trigger this. Correlate with change management tickets and testing schedules.
- **Antivirus migration**: Temporarily disabling Defender during transition to another AV product. This should be done via GPO, not ad-hoc PowerShell.
- **Enterprise policy misconfiguration**: Teams managing Defender via PowerShell instead of Group Policy (poor practice, but may be legitimate).

## Response Actions

1. **Re-enable Windows Defender immediately**: `Set-MpPreference -DisableRealtimeMonitoring $false`
2. **Remove any added exclusions**: `Remove-MpPreference -ExclusionPath '<path>'`
3. **Run a full malware scan** now that protection is restored: `Start-MpScan -ScanType FullScan`
4. **Check what malware was deployed** during the window Defender was disabled.
5. **Investigate the parent process** that invoked the PowerShell command.
6. **Review Windows Defender event logs** (Event ID 5001 = MAPS reporting disabled, 3002 = real-time protection disabled).
7. **Enable tamper protection** via Microsoft Defender Security Center to prevent future disabling.

## References

- [MITRE ATT&CK T1562.001](https://attack.mitre.org/techniques/T1562/001/)
- [Microsoft: Set-MpPreference documentation](https://docs.microsoft.com/en-us/powershell/module/defender/set-mppreference)
- [SigmaHQ: PowerShell disable Defender](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_disable_defender.yml)
