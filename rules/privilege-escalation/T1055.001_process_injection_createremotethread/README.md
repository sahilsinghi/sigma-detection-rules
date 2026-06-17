# T1055.001 — Process Injection via CreateRemoteThread

| Field | Value |
|-------|-------|
| **Technique** | [T1055.001](https://attack.mitre.org/techniques/T1055/001/) |
| **Tactic** | Privilege Escalation / Defense Evasion |
| **Severity** | Critical |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 8 (create_remote_thread) |

## Detection Logic

This rule detects process injection using the `CreateRemoteThread` API from non-system source processes into critical Windows system processes (`lsass.exe`, `svchost.exe`, `winlogon.exe`, `explorer.exe`, `csrss.exe`). `CreateRemoteThread` allows a process to create a thread in another process's address space, commonly used by malware to inject shellcode or DLLs.

The rule uses Sysmon EventID 8 (CreateRemoteThread), which requires Sysmon to be deployed with the `CreateRemoteThread` event enabled in its configuration. The filter excludes legitimate sources from `\Windows\System32\` and `\Windows\SysWOW64\`.

## Attack Scenario

An attacker's malware (e.g., a Cobalt Strike beacon) injects a Meterpreter shellcode into `svchost.exe` to evade endpoint detection that monitors for the malware's own process:

1. Malware calls `OpenProcess(PROCESS_ALL_ACCESS, FALSE, targetPID)` targeting `svchost.exe`
2. Allocates memory: `VirtualAllocEx(hProcess, NULL, shellcodeSize, MEM_COMMIT, PAGE_EXECUTE_READWRITE)`
3. Writes shellcode: `WriteProcessMemory(hProcess, pRemoteMem, shellcode, shellcodeSize, NULL)`
4. Creates remote thread: `CreateRemoteThread(hProcess, NULL, 0, pRemoteMem, NULL, 0, NULL)`

The injected code now runs in the context of `svchost.exe`, making it harder to detect and inheriting the process's SYSTEM privileges.

## False Positives

- **Security software (EDR/AV)**: Endpoint security products legitimately inject into processes for monitoring. These are excluded by the System32 filter, but some may have unusual paths. Whitelist specific security product paths.
- **Debuggers**: Development debuggers may inject threads for breakpoint handling. Whitelist development workstations or specific debugger processes.

## Response Actions

1. **Isolate the endpoint immediately** — process injection is a severe compromise indicator.
2. **Identify the source process** (via `SourceImage`) and kill it.
3. **Collect a memory dump** of both the source and target processes for forensic analysis.
4. **Scan all running processes** for injected code using EDR or a tool like Process Hacker.
5. **Check for C2 network connections** from the target process (e.g., `svchost.exe` connecting to external IPs).
6. **Conduct full IR** — process injection indicates advanced attacker capability and likely deep compromise.

## References

- [MITRE ATT&CK T1055.001](https://attack.mitre.org/techniques/T1055/001/)
- [Microsoft: CreateRemoteThread API](https://docs.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createremotethread)
- [SigmaHQ: Suspicious CreateRemoteThread targets](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/create_remote_thread/create_remote_thread_win_susp_targets.yml)
