# T1018 — Remote System Discovery via Network Scanning

| Field | Value |
|-------|-------|
| **Technique** | [T1018](https://attack.mitre.org/techniques/T1018/) |
| **Tactic** | Discovery |
| **Severity** | Medium |
| **Author** | Sahil Singhi |
| **Status** | Experimental |
| **Log Source** | Sysmon EventID 1 (process_creation) |

## Detection Logic

This rule detects execution of network scanning and host discovery tools (`nmap.exe`, `netscan.exe`, `masscan.exe`, `arp.exe`, `ping.exe`) with scan-indicative arguments (`-sn` for ping sweep, `-sV` for version scan, `-sS` for SYN scan, `-a` for all). Finding these tools on endpoints — especially with sweep or scan arguments — indicates network reconnaissance activity that should not occur on standard workstations.

The rule targets both attacker-introduced tools (nmap, masscan) and built-in Windows tools (arp, ping) when used with scan-indicative arguments.

## Attack Scenario

An attacker uses nmap dropped to a temp directory to map the internal network:
```
nmap.exe -sn 192.168.1.0/24 -oG hostscan.txt    (ping sweep)
nmap.exe -sV -p 22,445,3389 -iL hostscan.txt     (service version scan on live hosts)
```
The resulting host list and open service information guides lateral movement — the attacker identifies servers with port 445 (SMB) or 3389 (RDP) open for further exploitation.

## False Positives

- **Authorized network audits**: Network administrators or security teams running authorized inventory scans. Coordinate by exempting specific admin workstation IPs or user accounts.
- **Vulnerability scanners**: Nessus, Qualys, or OpenVAS agents running on dedicated scan hosts. Whitelist scanner host names or IP ranges.
- **IT monitoring**: Some monitoring solutions use ICMP pings or ARP for host discovery. Identify by parent process (monitoring agent) and whitelist.

## Response Actions

1. **Determine authorization** — check with the security team if a scan was scheduled.
2. **Identify what was scanned** by reviewing the command line arguments (IP range, port range).
3. **Check for the scan output file** (often `-oG`, `-oX`, or `-oN` output files in temp directories).
4. **Investigate the parent process** that launched the scanner.
5. **Block the scanner binary** from executing on endpoints using AppLocker or WDAC policies.
6. **Review network traffic** from the scanning host to identify subsequent exploitation attempts against discovered systems.

## References

- [MITRE ATT&CK T1018](https://attack.mitre.org/techniques/T1018/)
- [Nmap man page](https://nmap.org/book/man.html)
- [SigmaHQ: Network scan detection](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_susp_network_scan.yml)
