# T1547.001 — Persistence via Registry Run Keys

| Field | Value |
|-------|-------|
| **Technique** | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) |
| **Tactic** | Persistence |
| **Severity** | Medium |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 13 (registry_set) |

## Detection Logic

This rule monitors for writes to Windows Registry Run and RunOnce autostart keys under both HKCU and HKLM hives. These keys cause programs to execute automatically at logon or system startup. The rule applies a filter that excludes writes from processes running under `\Program Files\` or `\Windows\System32\` (typically legitimate software), focusing instead on writes from unusual process locations such as AppData, Temp, or user directories.

Requires Sysmon configured with registry monitoring for `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run*` and equivalent HKCU keys.

## Attack Scenario

After executing a dropper via a phishing document, malware writes its persistence entry to the Registry:
```
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v "WindowsDefenderHelper" /t REG_SZ /d "C:\Users\alice.jones\AppData\Roaming\WindowsDefender\mswinsvc.exe --hidden" /f
```
The registry value name is designed to masquerade as a legitimate Windows Defender helper. The executable path in AppData is a strong indicator that this is not a legitimate system entry.

## False Positives

- **Software installers**: Many legitimate applications write startup entries during installation. These typically write from `\Program Files\` paths (already filtered) but some may write from temp directories during install.
- **User-configured startup programs**: Users can add programs via Task Manager > Startup tab, which writes to HKCU Run keys. Filter by known-good user applications.
- **System management tools**: Group Policy or SCCM may write run keys from system processes — typically excluded by the filter already.

## Response Actions

1. **Identify the malicious entry**: `reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"`
2. **Delete the entry**: `reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" /v "<value_name>" /f`
3. **Kill the running process** corresponding to the run key value if currently active.
4. **Collect and analyze** the referenced executable for malware identification.
5. **Search for additional persistence** (scheduled tasks, services, startup folder entries).
6. **Hunt across the environment** for the same registry value name on other endpoints.

## References

- [MITRE ATT&CK T1547.001](https://attack.mitre.org/techniques/T1547/001/)
- [Microsoft: Run and RunOnce Registry Keys](https://docs.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys)
- [SigmaHQ: Registry ASEP modification](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_asep_reg_keys_modification_currentversion.yml)
