# T1082 — System Information Discovery via Built-in Tools

| Field | Value |
|-------|-------|
| **Technique** | [T1082](https://attack.mitre.org/techniques/T1082/) |
| **Tactic** | Discovery |
| **Severity** | Low |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 1 (process_creation) |

## Detection Logic

This rule detects execution of built-in Windows system reconnaissance tools (`systeminfo.exe`, `whoami.exe`, `hostname.exe`, `ipconfig.exe`, `nltest.exe`, `net.exe`, `wmic.exe`) when launched from non-explorer.exe parents. These tools provide attackers with OS version, installed patches, network configuration, domain membership, and user privilege information. The parent filter reduces false positives from legitimate user-initiated terminal use.

Severity is low for individual events but value comes from correlation: multiple of these commands in rapid succession from the same parent process (especially a non-standard binary) is a high-confidence post-exploitation indicator.

## Attack Scenario

After initial access, an attacker's implant executes a reconnaissance burst via Cobalt Strike's built-in commands or a custom script:
```
systeminfo            (OS version, patch level, domain info)
whoami /all           (privileges, group memberships)
ipconfig /all         (network interfaces, DNS servers)
nltest /domain_trusts (domain trusts for lateral movement planning)
```
This information is sent back to the C2 server, allowing the attacker to plan their next moves (privilege escalation path, lateral movement targets, data of interest).

## False Positives

- **IT diagnostic scripts**: Scripts that collect system information for inventory, compliance, or troubleshooting. These typically run from scheduled tasks or management tools.
- **Software installers**: Some applications check system requirements (OS version, memory, disk) using systeminfo or wmic during installation.
- **RMM tools**: Remote Monitoring and Management platforms (Datto, ConnectWise) regularly collect system info. Whitelist by parent process or service account.

## Response Actions

1. **Identify the parent process** — if it is a known malware binary or C2 beacon, escalate to full IR.
2. **Correlate with subsequent activity** — discovery commands are rarely the final objective; look for follow-on actions.
3. **Review network connections** from the same process at the same time (C2 check-in to report discovery results).
4. **Preserve logs** and create a timeline of activity on the affected host.

## References

- [MITRE ATT&CK T1082](https://attack.mitre.org/techniques/T1082/)
- [Microsoft: systeminfo documentation](https://docs.microsoft.com/en-us/windows-server/administration/windows-commands/systeminfo)
- [SigmaHQ: Suspicious recon activity](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_recon_activity.yml)
