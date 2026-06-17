# T1560.001 — Archive Collected Data with Password Protection

| Field | Value |
|-------|-------|
| **Technique** | [T1560.001](https://attack.mitre.org/techniques/T1560/001/) |
| **Tactic** | Collection |
| **Severity** | Medium |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 1 (process_creation) |

## Detection Logic

This rule detects use of archiving tools (7-Zip family, WinRAR) to create password-protected archives (flags `-p`, `-hp`) with the add operation (`a`). Password protection is specifically targeted because it prevents DLP solutions and network security tools from inspecting the archive contents, and it is a strong indicator of malicious data staging rather than legitimate backup (which typically uses the tool's own encryption or backup software, not password-protected archives created ad-hoc).

## Attack Scenario

After staging sensitive documents in a temp directory (T1005), the attacker compresses them with a password before exfiltration:
```
7za.exe a -tzip -pS3cr3tP@ss -mhe C:\Windows\Temp\data_exfil.zip C:\Windows\Temp\staging\*
```
Flags: `a` = add to archive, `-tzip` = ZIP format, `-p` = password, `-mhe` = encrypt headers (even file names are hidden). The resulting archive is then exfiltrated via PowerShell or bitsadmin.

## False Positives

- **Business users**: Encrypting archives for secure file transfer to external parties is legitimate. These typically happen from `\Documents` or `\Downloads`, not `\Temp`. Tune by excluding known-good source paths.
- **Security practices**: Some organizations require encrypted archives for sensitive data transfers. Identify specific users/teams and add exception policies.
- **Backup solutions**: Enterprise backup software occasionally uses 7-Zip for compression with encryption. Whitelist backup service account names.

## Response Actions

1. **Identify what was archived** by reviewing the source path in the command line.
2. **Locate the output archive** (destination path in command line) and preserve it as evidence.
3. **Check for exfiltration** — review network connections from the same process or user shortly after archive creation.
4. **Review the parent process** to understand the attack chain.
5. **Check if the archive was transferred externally** via email, FTP, HTTP upload, or cloud storage.
6. **Assess the archived data** for sensitivity and initiate breach notification procedures if necessary.

## References

- [MITRE ATT&CK T1560.001](https://attack.mitre.org/techniques/T1560/001/)
- [7-Zip FAQ](https://www.7-zip.org/faq.html)
- [SigmaHQ: Suspicious compression tool usage](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_compression_tool_usage.yml)
