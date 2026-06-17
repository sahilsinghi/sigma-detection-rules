# T1059.004 — Bash History Manipulation on Linux

| Field | Value |
|-------|-------|
| **Technique** | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) |
| **Tactic** | Execution / Defense Evasion |
| **Severity** | Medium |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Linux auditd (process_creation) |

## Detection Logic

This rule detects attempts to suppress or erase shell history on Linux systems. Indicators include setting `HISTFILE=/dev/null` (discard history entirely), `HISTSIZE=0` or `HISTFILESIZE=0` (set history size to zero), `unset HISTFILE` (remove the history file variable), truncating the history file (`> ~/.bash_history`), or using `history -c` to clear in-memory history. These are all anti-forensic techniques that prevent shell commands from being recorded, making post-incident reconstruction much harder.

Detection requires Linux auditd configured to log `execve` system calls, or a SIEM that ingests `/var/log/auth.log` and shell session logs. The rule monitors the `CommandLine` field populated by auditd EXECVE records.

## Attack Scenario

An attacker SSHs into a Linux server using a compromised credential. Before executing any post-exploitation commands, they run:
```bash
export HISTFILE=/dev/null
unset HISTFILE
history -c
```
This ensures no record of their commands appears in `.bash_history`, complicating forensic analysis after detection. This is often one of the first commands run after gaining shell access.

## False Positives

- **Security automation scripts**: Some scripts deliberately disable history when handling sensitive credentials (e.g., vault password entry scripts). Document and whitelist by script path or user.
- **CI/CD pipelines**: Automated build systems may clear history as part of environment cleanup. Whitelist specific service account usernames.
- **Bastion host configurations**: Some organizations configure bastion hosts to disable history recording for compliance or privacy reasons. Whitelist the bastion host hostname.

## Response Actions

1. **Immediately review active SSH sessions** on the affected host (`who`, `w`, `last`).
2. **Collect a memory dump** if possible — commands executed in memory may be recoverable.
3. **Check `/var/log/auth.log`** and auditd logs for all commands executed in the session before history suppression.
4. **Review other forensic artifacts**: `/proc/<pid>/cmdline`, `strace` output if the session is still active, and shell startup file modifications.
5. **Check for persistence** mechanisms: cron jobs, systemd units, SSH authorized_keys changes, SUID binaries.
6. **Block the source IP** at the firewall if the logon was from an external address.

## References

- [MITRE ATT&CK T1059.004](https://attack.mitre.org/techniques/T1059/004/)
- [GNU Bash: History Facilities](https://www.gnu.org/software/bash/manual/html_node/Bash-History-Facilities.html)
- [SigmaHQ: Linux history tampering](https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/proc_creation_lnx_history_tampering.yml)
