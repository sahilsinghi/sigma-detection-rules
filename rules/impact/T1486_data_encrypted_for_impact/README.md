# T1486 — Ransomware Activity: File Encryption or Shadow Copy Deletion

| Field | Value |
|-------|-------|
| **Technique** | [T1486](https://attack.mitre.org/techniques/T1486/) |
| **Tactic** | Impact |
| **Severity** | Critical |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 11 (file_event) / EventID 1 (process_creation) |

## Detection Logic

This rule detects ransomware activity via two complementary sub-detections:

1. **Ransomware file extensions (EventID 11)**: Files created or renamed with known ransomware extensions (`.encrypted`, `.locked`, `.wnry`, `.WNCRYPT`, `.locky`, `.cerber`, `.ryuk`, etc.). A single file with such an extension is suspicious; hundreds in seconds is confirmed ransomware.

2. **Shadow copy deletion (EventID 1)**: `vssadmin.exe delete shadows /all` is executed by nearly all ransomware families before or during encryption to prevent recovery via Windows shadow copies. This is a near-100% confidence ransomware indicator.

**Note**: The shadow copy deletion variant is higher confidence and lower false positive rate than the file extension detection alone.

## Attack Scenario

A REvil/LockBit-style ransomware attack chain:
1. **Pre-encryption** (T1070.004): `vssadmin.exe delete shadows /all /quiet` — deletes all shadow copies
2. **Encryption**: The ransomware binary iterates files and writes encrypted versions with `.encrypted` extension
3. **Ransom note**: `README_DECRYPT.txt` is dropped in each directory

The attack is often preceded by 2-4 hours of hands-on-keyboard activity: credential dumping, lateral movement to maximize impact, exfiltration of data for double-extortion, and disabling of backup solutions.

The Sysmon EventID 11 events generated during mass encryption will number in the thousands, making it distinctive in volume even if the extension pattern is not immediately recognized.

## False Positives

- **Legitimate encryption software**: Applications like VeraCrypt or BitLocker may use `.enc` or similar extensions. Identify specific applications and whitelist by `Image` path.
- **Security testing**: Red team or tabletop exercises that simulate ransomware behavior. Coordinate with security teams on testing windows.
- **Backup software**: Some backup solutions encrypt files with custom extensions. Whitelist specific backup agent process paths.
- **Shadow copy deletion FP**: Windows built-in disk cleanup, some antivirus tools, or storage management solutions may delete shadow copies. These are rare legitimate cases.

## Response Actions

**CRITICAL — Act immediately. Every second of delay increases the scope of encryption.**

1. **ISOLATE ALL AFFECTED SYSTEMS** from the network immediately (disconnect network cable or disable NIC).
2. **Do NOT shut down** systems — encrypted files in memory may be recoverable, and shutting down destroys volatile evidence.
3. **Stop the ransomware process** if still running (use Task Manager or kill command from a local session).
4. **Invoke the Incident Response Plan** and notify the security team, management, and legal.
5. **Identify the blast radius** — check which systems have the ransom extension files or the shadow copy deletion event.
6. **Preserve forensic evidence**: memory dumps, network captures, log files.
7. **Do NOT pay the ransom** without legal/executive consultation.
8. **Restore from offline/immutable backups** after the environment is fully cleaned and re-imaged.
9. **Identify patient zero** — how did ransomware get in? (phishing, RDP, vulnerable service)
10. **Notify law enforcement** (FBI, CISA) — ransomware is a criminal act.

## References

- [MITRE ATT&CK T1486](https://attack.mitre.org/techniques/T1486/)
- [CISA Ransomware Guide](https://www.cisa.gov/ransomware)
- [SigmaHQ: Ransomware file extensions](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/file/file_event/file_event_win_ransomware_extensions.yml)
