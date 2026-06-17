# T1548.002 — UAC Bypass via Fodhelper Registry Hijacking

| Field | Value |
|-------|-------|
| **Technique** | [T1548.002](https://attack.mitre.org/techniques/T1548/002/) |
| **Tactic** | Privilege Escalation / Defense Evasion |
| **Severity** | High |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 13 (registry_set) |

## Detection Logic

This rule detects the fodhelper.exe UAC bypass technique. Fodhelper.exe (`C:\Windows\System32\fodhelper.exe`) is a Windows binary marked as auto-elevated (it runs elevated without a UAC prompt). It checks `HKCU\Software\Classes\ms-settings\shell\open\command` before running its default handler. An attacker can write a custom command to this registry path, and when fodhelper.exe is launched, it will execute the attacker's command with elevated privileges.

The rule detects: (1) writes to the `ms-settings\shell\open\command` key by processes NOT originating from System32/SysWOW64, OR (2) any registry writes by `fodhelper.exe` itself (which would be anomalous).

## Attack Scenario

An attacker with a medium-integrity shell (e.g., from a phishing payload) wants to elevate to high integrity without triggering a UAC prompt:

```powershell
# Step 1: Write malicious command to registry
New-Item -Path "HKCU:\Software\Classes\ms-settings\shell\open\command" -Force
Set-ItemProperty -Path "HKCU:\Software\Classes\ms-settings\shell\open\command" -Name "(Default)" -Value "cmd.exe /c payload.exe"

# Step 2: Launch fodhelper to trigger the bypass
Start-Process fodhelper.exe
```

This results in `cmd.exe /c payload.exe` running at high integrity, bypassing UAC without any user prompt.

## False Positives

- **Legitimate Windows Feature management**: Fodhelper.exe making legitimate registry accesses. These would typically not involve writing to the command key.
- **Security testing tools**: Red team exercises may trigger this detection. Correlate with authorized testing schedules.
- **Very rare application use**: Extremely rare legitimate use of the ms-settings protocol with custom handlers.

## Response Actions

1. **Delete the malicious registry key**: `reg delete "HKCU\Software\Classes\ms-settings" /f`
2. **Kill any elevated processes** spawned by the bypass.
3. **Investigate the process** that wrote the registry key (look at `Image` in the Sysmon event).
4. **Check for post-exploitation activity** in the high-integrity process context (new accounts, services, run keys).
5. **Identify the initial access vector** that gave the attacker their first medium-integrity shell.
6. **Consider enabling Credential Guard** and reviewing UAC configuration (level 4/Always Notify).

## References

- [MITRE ATT&CK T1548.002](https://attack.mitre.org/techniques/T1548/002/)
- [Original fodhelper research](https://winscripting.blog/2017/05/12/first-entry-welcome-and-uac-bypass/)
- [SigmaHQ: UAC bypass via fodhelper](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/registry/registry_set/registry_set_uac_bypass_fodhelper.yml)
