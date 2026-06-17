# T1543.003 — Suspicious Windows Service Creation

| Field | Value |
|-------|-------|
| **Technique** | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) |
| **Tactic** | Persistence |
| **Severity** | High |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 1 (process_creation) |

## Detection Logic

This rule detects Windows service creation using `sc.exe create` or PowerShell `New-Service` when the service binary path or command line contains suspicious indicators: paths in Temp or AppData directories, or scripting interpreters (powershell.exe, cmd.exe, mshta, wscript) as the service binary. Legitimate software installations typically use paths under `\Program Files\` and point to dedicated service executables, not scripting engines.

The rule requires both the service creation command AND a suspicious path indicator, reducing false positives from legitimate software that creates services during installation.

## Attack Scenario

After achieving SYSTEM privileges, an attacker establishes persistence by creating a new Windows service:
```
sc.exe create "WindowsUpdateSvc" binPath= "C:\Users\Public\Downloads\svchosts.exe -k netsvcs" start= auto
sc.exe start "WindowsUpdateSvc"
```
The service name mimics a legitimate Windows service, but the binary path points to `C:\Users\Public\Downloads\` — an unusual location for a system service.

## False Positives

- **Legitimate software installers**: Some third-party software creates services during installation. These are typically caught by the path filter if they install to Program Files, but some may install to unusual locations.
- **Development environments**: Developers testing service-based applications may create services pointing to build output directories.
- **IT automation**: Management platforms may create services as part of deployment workflows.

## Response Actions

1. **Stop the service**: `sc.exe stop "<service_name>"`
2. **Disable the service**: `sc.exe config "<service_name>" start= disabled`
3. **Collect the service binary** for malware analysis before deletion.
4. **Delete the service**: `sc.exe delete "<service_name>"`
5. **Review the Service Control Manager log** (System EventID 7045) for additional context.
6. **Search other endpoints** for the same service name using SIEM queries.

## References

- [MITRE ATT&CK T1543.003](https://attack.mitre.org/techniques/T1543/003/)
- [Microsoft: sc create command](https://docs.microsoft.com/en-us/windows-server/administration/windows-commands/sc-create)
- [SigmaHQ: Service creation](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_sc_create_service.yml)
