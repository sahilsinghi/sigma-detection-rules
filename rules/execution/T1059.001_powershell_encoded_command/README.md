# T1059.001 — PowerShell Encoded Command Execution

| Field | Value |
|-------|-------|
| **Technique** | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) |
| **Tactic** | Execution |
| **Severity** | High |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 1 (process_creation) |

## Detection Logic

This rule detects PowerShell processes launched with the `-EncodedCommand` (or its aliases `-enc`, `-EC`) flag, which accepts a base64-encoded command string. While this flag has legitimate uses, it is heavily abused by malware, offensive toolkits (Cobalt Strike, Metasploit, Empire), and living-off-the-land attacks to obfuscate the actual command being executed and bypass simple string-based detection.

The rule looks for these flags anywhere in the `CommandLine` field of Sysmon EventID 1 events. The presence of hidden window flags (`-w hidden`, `-NonI`) alongside `-EncodedCommand` significantly raises the confidence of malicious activity.

**Requires**: Sysmon deployed with process creation logging, or Windows Security audit policy with process command-line auditing enabled.

## Attack Scenario

After gaining initial access via a phishing document, an attacker uses a macro to launch PowerShell with an encoded command to download and execute a Cobalt Strike beacon:

```
powershell.exe -NonI -W Hidden -EncodedCommand JABjAGwAaQBlAG4AdAAgAD0A...
```

The base64 string decodes to a PowerShell download cradle that fetches the beacon from the C2 server. Using encoding prevents the raw malicious URL from appearing in logs or being detected by string-matching security tools.

## False Positives

- **SCCM/Intune**: Software deployment tools frequently use encoded PowerShell for complex installation scripts. Whitelist by `ParentImage` (e.g., `ccmexec.exe`, `sms_def.mof`).
- **Administrative one-liners**: Experienced administrators sometimes encode complex multi-line scripts to avoid quoting issues. Identify and document specific admin tools and whitelist them.
- **Application frameworks**: Some applications (e.g., VMware, certain monitoring agents) internally call PowerShell with encoded commands. Identify these by reviewing `ParentImage` and whitelist.

**Tuning tip**: Correlate with `IntegrityLevel: High` or `System` and presence of `-w hidden` or `-NonI` to reduce FPs and increase confidence.

## Response Actions

1. **Decode the base64 command** using: `[System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String('<encoded_string>'))`
2. **Kill the PowerShell process** if still running and the decoded command is confirmed malicious.
3. **Isolate the endpoint** if the decoded payload reveals a download cradle or C2 connection.
4. **Check for network connections** from the PowerShell process (Sysmon EventID 3 correlated by ProcessGuid).
5. **Review parent process** to determine the initial access vector (Word macro, browser exploit, etc.).
6. **Hunt for persistence** — check Run keys, scheduled tasks, and services created by the PowerShell process.

## References

- [MITRE ATT&CK T1059.001](https://attack.mitre.org/techniques/T1059/001/)
- [Microsoft: PowerShell.exe documentation](https://docs.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe)
- [SigmaHQ: PowerShell encoded command](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_powershell_encoded_cmd.yml)
