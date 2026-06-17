# T1486 — Data Encrypted for Impact (Ransomware): Attack-to-Alert Triplet

**ATT&CK Reference:** https://attack.mitre.org/techniques/T1486/

---

## Attack Command

```cmd
REM Phase 1 — Delete Volume Shadow Copies (prevent recovery; nearly universal ransomware step)
vssadmin.exe delete shadows /all /quiet
wmic shadowcopy delete
bcdedit /set {default} recoveryenabled No
bcdedit /set {default} bootstatuspolicy ignoreallfailures

REM Phase 2 — Disable Windows backup / recovery
wbadmin DELETE CATALOG -quiet
wbadmin DELETE SYSTEMSTATEBACKUP -deleteOldest

REM Phase 3 — Disable Windows Defender (often done before encryption loop)
powershell.exe -Command "Set-MpPreference -DisableRealtimeMonitoring $true"

REM Phase 4 — Execute ransomware payload (mass file encryption)
C:\Users\Public\svc_update.exe --encrypt --path C:\Users --extension .locked --delete-originals
```

```powershell
# Alternative: PowerShell-based encryptor (seen in several ransomware families)
Get-ChildItem -Path C:\Users -Recurse -Include *.docx,*.xlsx,*.pdf,*.jpg | ForEach-Object {
    # [Encryption logic omitted — each file gets renamed with .locked extension]
    Rename-Item $_.FullName -NewName ($_.FullName + ".locked")
}
```

---

## Expected Sysmon Logs — Two-Stage Detection

**Stage 1 — Shadow Copy Deletion (EventID 1 — Process Creation):**
```xml
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon"/>
    <EventID>1</EventID>
    <TimeCreated SystemTime="2024-03-15T22:01:11.001Z"/>
    <Computer>CORP-FS-001</Computer>
  </System>
  <EventData>
    <Data Name="RuleName">-</Data>
    <Data Name="UtcTime">2024-03-15 22:01:11.001</Data>
    <Data Name="ProcessId">8844</Data>
    <Data Name="Image">C:\Windows\System32\vssadmin.exe</Data>
    <Data Name="CommandLine">vssadmin.exe delete shadows /all /quiet</Data>
    <Data Name="User">CORP\SYSTEM</Data>
    <Data Name="ParentImage">C:\Users\Public\svc_update.exe</Data>
    <Data Name="IntegrityLevel">System</Data>
  </EventData>
</Event>
```

**Stage 2 — File Encryption (EventID 11 — FileCreate):**
```xml
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <Provider Name="Microsoft-Windows-Sysmon"/>
    <EventID>11</EventID>
    <TimeCreated SystemTime="2024-03-15T22:02:44.882Z"/>
    <Computer>CORP-FS-001</Computer>
  </System>
  <EventData>
    <Data Name="RuleName">-</Data>
    <Data Name="UtcTime">2024-03-15 22:02:44.882</Data>
    <Data Name="ProcessGuid">{4c9e3b5a-5f6a-65f4-0000-001011223344}</Data>
    <Data Name="ProcessId">9001</Data>
    <Data Name="Image">C:\Users\Public\svc_update.exe</Data>
    <Data Name="TargetFilename">C:\Users\finance\Q4-Budget.xlsx.locked</Data>
    <Data Name="CreationUtcTime">2024-03-15 22:02:44.882</Data>
  </EventData>
</Event>
```

---

## Expected Sigma Alert

- **Rule file:** `rules/impact/T1486_data_encrypted_for_impact/rule.yml`
- **Trigger field:** `TargetFilename` ends with `.locked` OR (`Image` ends with `\vssadmin.exe` AND `CommandLine` contains `delete shadows`)
- **Expected level:** `critical`
- **Rule ID:** `a5ca0561-7cf1-4b04-b361-123f9607c2eb`

**Splunk SPL (from `compiled/splunk.spl`):**
```spl
TargetFilename IN ("*.encrypted", "*.locked", "*.crypto", "*.crypt", "*.enc", "*.ransom", "*.wnry", "*.WNCRYPT", "*.locky", "*.cerber", "*.zepto", "*.ryuk") OR (Image="*\vssadmin.exe" CommandLine="*delete shadows*")
```

**Splunk SPL — with mass-rename threshold (recommended production query):**
```spl
index=sysmon EventCode=11 TargetFilename IN ("*.encrypted", "*.locked", "*.crypto", "*.crypt", "*.enc", "*.ryuk", "*.locky")
| bucket _time span=5m
| stats count by Image, ComputerName, _time
| where count >= 20
| sort -count
```

**Sentinel KQL (from `compiled/sentinel.kql`):**
```kql
union (
    DeviceFileEvents
    | where ActionType == "FileCreated"
    | where FileName has_any (".locked", ".encrypted", ".ryuk", ".locky", ".cerber", ".wnry")
    | project TimeGenerated, DeviceName, InitiatingProcessFileName, FileName, FolderPath
),
(
    DeviceProcessEvents
    | where FileName =~ "vssadmin.exe"
    | where ProcessCommandLine contains "delete shadows"
    | project TimeGenerated, DeviceName, FileName, ProcessCommandLine
)
```

---

## Analyst Notes

- **Time gap between stages is critical:** VSS deletion (Stage 1) typically precedes the encryption loop by 2–10 minutes — if you catch Stage 1, you may have a narrow response window to isolate the host before mass encryption completes
- Correlate the `ParentImage` of vssadmin.exe (C:\Users\Public\svc_update.exe) — this binary is the ransomware dropper; check EventID 11 for when it arrived on disk and EventID 3 for any C2 beaconing from it
- Mass file rename events (EventID 11) at a rate of >20/minute from a single process is an unmistakable signal — the threshold SPL above catches this pattern
- For file servers (SMB shares), check EventID 5140/5145 to see if the encryption is being performed remotely over SMB — this indicates the ransomware is running on a different host than the file server
- `CORP\SYSTEM` integrity context means the attacker has already escalated to SYSTEM-level privileges — this is a very late-stage indicator

---

## Tuning Guidance

- **VSS deletion is almost never legitimate:** The `vssadmin delete shadows` signature has near-zero false positives in production environments; it can be classified as `critical` and auto-escalated without analyst triage first
- **Extension-based detection:** The `.enc` extension has some legitimate use (PGP/GnuPG). Filter to `NOT Image IN ("*\gpg.exe", "*\gpg2.exe", "*\Kleopatra.exe")` to exclude legitimate encryption tools
- **Threshold-based detection:** The mass rename threshold (20+ events in 5 minutes from a single process) dramatically reduces false positives compared to any single `.locked` file creation
- **Response automation:** Consider pairing this rule with a SOAR playbook to auto-isolate the host from the network when the threshold is breached; minutes matter in a ransomware incident
