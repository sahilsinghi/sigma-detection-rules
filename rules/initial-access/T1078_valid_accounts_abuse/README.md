# T1078 — Service Account Remote Interactive Logon

| Field | Value |
|-------|-------|
| **Technique** | [T1078](https://attack.mitre.org/techniques/T1078/) |
| **Tactic** | Initial Access |
| **Severity** | High |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Windows Security EventID 4624 |

## Detection Logic

This rule targets Windows Security event 4624 (successful logon) where the `LogonType` is 10 (RemoteInteractive / RDP) and the `TargetUserName` begins with `svc-`, indicating a service account. Service accounts are designed to run background services or scheduled tasks and should never be used for interactive remote desktop sessions. This pattern indicates either credential theft (an attacker using a stolen service account credential) or a policy violation that creates significant risk.

The `svc-` prefix is a common naming convention for service accounts in Active Directory environments. Adjust the prefix filter to match your organization's naming standard.

## Attack Scenario

An attacker compromises a service account credential via password spraying, credential dumping, or by extracting credentials from a configuration file. They then use this credential to establish an RDP session to a server or workstation, leveraging the account's potentially broad permissions. Service accounts are valuable targets because they often have elevated privileges across multiple systems, are rarely monitored, and don't trigger lockouts as quickly as user accounts.

## False Positives

- **Troubleshooting sessions**: Administrators may occasionally use service account credentials for troubleshooting broken service configurations. This should be a documented exception with a ticket number.
- **Automated RDP sessions**: Some monitoring or deployment tools use RDP programmatically. Identify and whitelist the source IPs or workstation names of these tools.
- **Shared admin accounts**: Organizations using `svc-` prefixed accounts as shared admin accounts should remediate this practice and whitelist specific accounts temporarily.

## Response Actions

1. **Verify the logon** with the account owner — determine if it was authorized.
2. **Reset the service account password** immediately if unauthorized.
3. **Audit the service account permissions** and reduce to least privilege.
4. **Review all logon events** for this account across all systems in the past 30 days.
5. **Check for persistence mechanisms** created during the RDP session (new accounts, scheduled tasks, registry run keys).
6. **Rotate all credentials** the service account had access to (database passwords, API keys stored in the service's config).
7. **Implement a Privileged Access Workstation (PAW)** policy if not already in place.

## References

- [MITRE ATT&CK T1078](https://attack.mitre.org/techniques/T1078/)
- [Microsoft: Event 4624 documentation](https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [CIS Benchmark: Service Account Controls](https://www.cisecurity.org/benchmark/microsoft_windows_server)
