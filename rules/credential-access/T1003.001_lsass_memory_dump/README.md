# T1003.001 — LSASS Memory Access for Credential Dumping

| Field | Value |
|-------|-------|
| **Technique** | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) |
| **Tactic** | Credential Access |
| **Severity** | Critical |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 10 (process_access) |

## Detection Logic

This rule monitors for processes accessing LSASS (`C:\Windows\System32\lsass.exe`) with memory-read access rights commonly used by credential dumping tools:
- `0x1010` = `PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION` (Mimikatz default)
- `0x1410` = `PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_VM_READ`
- `0x147a` = Full access combination used by some dumping tools
- `0x1fffff` = `PROCESS_ALL_ACCESS`

The rule excludes accesses from `\Windows\System32\` and `\Windows\SysWOW64\` (legitimate system processes). Requires Sysmon EventID 10 (ProcessAccess) with LSASS as target.

## Attack Scenario

An attacker with SYSTEM or SeDebugPrivilege runs Mimikatz to dump credentials:

```
mimikatz.exe "privilege::debug" "sekurlsa::logonpasswords" "exit"
```

Sysmon captures the OpenProcess call with `GrantedAccess: 0x1410`, targeting `lsass.exe`. The dumped credentials include NTLM hashes, Kerberos tickets, and plaintext passwords (if WDigest authentication is enabled), enabling pass-the-hash attacks and lateral movement.

## False Positives

- **Security software (EDR/AV)**: Many security products access LSASS for credential protection monitoring. These are usually excluded by the System32 filter but some security vendors install to non-standard paths.
- **Windows Defender Credential Guard**: May legitimately access LSASS. If deployed, whitelist the specific Credential Guard process path.
- **Microsoft tools**: Windows Error Reporting (`WerFault.exe`) and similar tools may access LSASS. Whitelist specific Microsoft tool paths if needed.

## Response Actions

1. **Isolate the endpoint immediately** — LSASS access is a critical compromise indicator.
2. **Assume all credentials cached on this endpoint are compromised**.
3. **Force password resets** for all users who logged into this system (check Security EventID 4624 for the past 30 days).
4. **Rotate service account passwords** for any service accounts with logon sessions on this host.
5. **Invalidate Kerberos tickets** by resetting the krbtgt account password twice (if domain-wide compromise is suspected).
6. **Identify the dumping tool** from the `SourceImage` path and perform malware analysis.
7. **Review for lateral movement** using the dumped credentials across all systems.
8. **Enable Windows Defender Credential Guard** to prevent future plaintext credential exposure.

## References

- [MITRE ATT&CK T1003.001](https://attack.mitre.org/techniques/T1003/001/)
- [Microsoft: Process Security and Access Rights](https://docs.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [SigmaHQ: LSASS process access](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_access/proc_access_win_lsass_access.yml)
