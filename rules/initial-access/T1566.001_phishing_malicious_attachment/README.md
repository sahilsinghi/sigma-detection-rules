# T1566.001 — Office Application Spawning Suspicious Child Process

| Field | Value |
|-------|-------|
| **Technique** | [T1566.001](https://attack.mitre.org/techniques/T1566/001/) |
| **Tactic** | Initial Access |
| **Severity** | High |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 1 (process_creation) |

## Detection Logic

This rule monitors for Microsoft Office applications (WINWORD.EXE, EXCEL.EXE, POWERPNT.EXE) spawning known living-off-the-land binaries such as `cmd.exe`, `powershell.exe`, `wscript.exe`, `mshta.exe`, `regsvr32.exe`, and `certutil.exe`. Office applications have no legitimate reason to spawn these processes under normal use. The presence of such a parent-child relationship is a strong indicator of malicious macro execution triggered by a phishing document.

The detection relies on the `ParentImage` field provided by Sysmon process creation events (EventID 1), which requires Sysmon to be deployed with a configuration that logs parent process information.

## Attack Scenario

An attacker crafts a malicious Word document (`Invoice_Q4_2024.docm`) and sends it as an email attachment. The victim opens the document and enables macros when prompted by a social engineering lure ("Enable content to view the document"). The VBA macro executes a PowerShell one-liner that downloads and executes a second-stage payload from an attacker-controlled server, establishing an initial foothold in the environment.

Observed TTPs:
- Macro-enabled Office documents (.docm, .xlsm, .xlsb)
- PowerShell download cradles (`IEX`, `DownloadString`, `WebClient`)
- Process chain: WINWORD.EXE → powershell.exe → (beacon/RAT)

## False Positives

- **Legitimate business macros**: Finance or HR teams may use Office macros that invoke PowerShell for automation. Document these by ParentCommandLine hash or specific macro names in an allowlist.
- **Office add-ins**: Some add-ins or Office plugins spawn helper processes. Audit installed add-ins and whitelist known-good ones.
- **PDF/Print utilities**: Tools like PDF converters integrated with Office may spawn child processes. Investigate and whitelist specific known-good process chains.

**Tuning recommendation**: Add a filter on `CommandLine` to exclude known-good scripts (e.g., by hash or specific argument strings) after confirming they are legitimate.

## Response Actions

1. **Isolate the endpoint** immediately to prevent lateral movement or beaconing.
2. **Kill the child process** (powershell.exe or equivalent) if still running.
3. **Quarantine the attachment** and identify the phishing email in the mail gateway.
4. **Collect memory dump** of the parent Office process before termination for forensic analysis.
5. **Search for lateral movement** — check if the beacon phoned home and whether any credentials were compromised.
6. **Block the C2 IP/domain** at the firewall/proxy level.
7. **Notify the user** and conduct phishing awareness follow-up.
8. **Scan all endpoints** that received the same email for identical process chains.

## References

- [MITRE ATT&CK T1566.001](https://attack.mitre.org/techniques/T1566/001/)
- [Microsoft: Attack surface reduction rules](https://docs.microsoft.com/en-us/microsoft-365/security/defender-endpoint/attack-surface-reduction)
- [SigmaHQ: Office spawning suspicious process](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_office_spawn_exe_from_users_dir.yml)
