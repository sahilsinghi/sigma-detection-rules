# T1552.001 — Process Searching for Credential Files

| Field | Value |
|-------|-------|
| **Technique** | [T1552.001](https://attack.mitre.org/techniques/T1552/001/) |
| **Tactic** | Credential Access |
| **Severity** | Medium |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 1 (process_creation) |

## Detection Logic

This rule detects processes with command lines referencing common credential-bearing file names and paths: `unattend.xml` (Windows deployment answer files containing admin passwords), `web.config` (IIS application credentials), `id_rsa` (SSH private keys), `.aws\credentials` (AWS access keys), and generic names like `password.txt`. Attackers systematically search for these files to harvest credentials for privilege escalation or lateral movement.

The rule monitors the `CommandLine` field for these file name patterns, catching searches via PowerShell, cmd, type, findstr, or direct file access commands.

## Attack Scenario

An attacker with initial foothold uses PowerShell to search the filesystem for credential files:
```powershell
Get-ChildItem -Path C:\ -Recurse -Include unattend.xml,web.config,id_rsa,*.env -ErrorAction SilentlyContinue
```
Finding a `web.config` with database connection strings, they extract SQL Server credentials and use them to access the database server, exfiltrating customer data.

Common credential file locations:
- `C:\Windows\Panther\unattend.xml`
- `C:\Windows\System32\sysprep\sysprep.inf`
- `C:\inetpub\wwwroot\web.config`

## False Positives

- **Vulnerability scanners**: Nessus, Qualys, or similar tools may search for exposed credential files as part of authorized assessments.
- **Configuration management**: Ansible, Chef, or Puppet agents may access web.config or similar files for deployment configuration.
- **Developer workstations**: Developers legitimately access their own SSH keys and .env files. Tune by excluding known developer workstations or user accounts.

## Response Actions

1. **Identify the process** conducting the search and determine if it is legitimate.
2. **Check if any credential files were found and read** (file access telemetry, if available).
3. **Rotate any credentials** stored in the files that were accessed.
4. **Remove plaintext credentials** from files and replace with secure alternatives (encrypted config, secrets manager).
5. **Review the parent process** to understand the attack chain.

## References

- [MITRE ATT&CK T1552.001](https://attack.mitre.org/techniques/T1552/001/)
- [Microsoft: Windows Unattend.xml security](https://docs.microsoft.com/en-us/windows-hardware/manufacture/desktop/update-windows-settings-and-scripts-create-your-own-answer-file-sxs)
- [SigmaHQ: Credential file search](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_search_credentials.yml)
