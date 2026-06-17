# T1558.003 — Kerberoasting via TGS Request with RC4 Encryption

| Field | Value |
|-------|-------|
| **Technique** | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) |
| **Tactic** | Credential Access |
| **Severity** | High |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Windows Security EventID 4769 |

## Detection Logic

This rule detects Kerberoasting by identifying Kerberos TGS service ticket requests (EventID 4769) using RC4-HMAC encryption (type `0x17`). Modern Active Directory environments default to AES256 (`0x12`) or AES128 (`0x11`) encryption for service tickets. A request for RC4-encrypted tickets for non-computer accounts (not ending in `$`) indicates an attacker requesting tickets that can be cracked offline, as RC4-encrypted tickets are significantly faster to crack than AES-encrypted ones.

Requires "Audit Kerberos Service Ticket Operations" to be enabled (Success) in the domain controller's audit policy.

## Attack Scenario

An attacker with any domain user account runs a Kerberoasting tool (Rubeus, GetUserSPNs.py, Invoke-Kerberoast):
```
Rubeus.exe kerberoast /rc4opsec /outfile:hashes.txt
```
The tool requests RC4-encrypted TGS tickets for all service accounts with SPNs. The resulting tickets are saved to a file and cracked offline using Hashcat:
```
hashcat -m 13100 hashes.txt wordlist.txt --rules rockyou-30000.rule
```
If successful, the attacker recovers the service account's plaintext password.

## False Positives

- **Legacy applications**: Applications or clients that only support RC4 authentication will generate legitimate RC4 ticket requests. Identify these systems and whitelist specific ServiceName values.
- **Older Windows systems**: Pre-Windows 2008 systems default to RC4. Identify and whitelist, then plan to upgrade or configure them for AES.
- **Monitoring tools**: Some availability monitoring tools request service tickets to verify service reachability.

## Response Actions

1. **Identify the requesting user** (`TargetUserName`) and source IP (`IpAddress`) from the event.
2. **Determine if the request was authorized** — compare with the list of known Kerberoasting assessment activities.
3. **Rotate the targeted service account passwords** immediately to long, complex passwords (>25 characters).
4. **Audit all service accounts** with SPNs: `Get-ADUser -Filter {ServicePrincipalName -ne "$null"} -Properties ServicePrincipalName`
5. **Enable AES-only encryption** for service accounts where possible: `Set-ADUser -Identity <svc> -KerberosEncryptionType AES256`
6. **Consider using Group Managed Service Accounts (gMSA)** which use auto-rotating 240-character passwords that cannot be cracked.

## References

- [MITRE ATT&CK T1558.003](https://attack.mitre.org/techniques/T1558/003/)
- [Microsoft: Event 4769 documentation](https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4769)
- [ADSecurity: Kerberoasting explained](https://adsecurity.org/?p=2053)
