# Sigma Detection Rules

![CI](https://github.com/sahilsinghi/sigma-detection-rules/actions/workflows/ci.yml/badge.svg)
![Rules](https://img.shields.io/badge/rules-31-blue)
![Tactics](https://img.shields.io/badge/tactics-12-orange)
![License](https://img.shields.io/badge/license-MIT-green)
![ATT&CK](https://img.shields.io/badge/ATT%26CK-v14-red)

> Curated, production-quality Sigma detection rules covering 31 ATT&CK techniques across 12 tactics. Every rule compiles to **Splunk SPL**, **Microsoft Sentinel KQL**, **Elastic DSL**, and **Wazuh XML** — validated on every push by GitHub Actions CI.

---

## Coverage at a Glance

| Tactic | Rules | Techniques |
|--------|------:|------------|
| Initial Access | 2 | T1566.001, T1078 |
| Execution | 4 | T1059.001, T1059.003, T1059.004, T1053.005 |
| Persistence | 4 | T1547.001, T1136.001, T1543.003, T1505.003 |
| Privilege Escalation | 2 | T1548.002, T1055.001 |
| Defense Evasion | 3 | T1562.001, T1070.001, T1036.005 |
| Credential Access | 4 | T1003.001, T1110.003, T1552.001, T1558.003 |
| Discovery | 3 | T1087.001, T1082, T1018 |
| Lateral Movement | 3 | T1021.002, T1021.001, T1570 |
| Collection | 2 | T1005, T1560.001 |
| Command and Control | 2 | T1071.001, T1048.003 |
| Exfiltration | 1 | T1041 |
| Impact | 1 | T1486 |
| **Total** | **31** | **32 sub-techniques** |

---

## Repository Structure

```
sigma-detection-rules/
│
├── rules/                          # All 31 Sigma rules, organized by tactic
│   ├── initial-access/
│   │   ├── T1566.001_phishing_malicious_attachment/
│   │   │   ├── rule.yml            # Sigma YAML rule (the source of truth)
│   │   │   ├── sample-log.evtx.xml # Representative Windows event log fragment
│   │   │   ├── README.md           # Technique background, FPs, response actions
│   │   │   └── compiled/
│   │   │       ├── splunk.spl      # Splunk SPL search
│   │   │       ├── sentinel.kql    # Microsoft Sentinel KQL query
│   │   │       ├── elastic.json    # Elastic Lucene DSL query
│   │   │       └── wazuh.xml       # Wazuh rule XML
│   │   └── T1078_valid_accounts_abuse/
│   ├── execution/
│   ├── persistence/
│   ├── privilege-escalation/
│   ├── defense-evasion/
│   ├── credential-access/
│   ├── discovery/
│   ├── lateral-movement/
│   ├── collection/
│   ├── command-and-control/
│   ├── exfiltration/
│   └── impact/
│
├── scripts/
│   ├── convert.py                  # Sigma converter: YAML → SPL/KQL/Elastic/Wazuh
│   └── export_navigator.py         # ATT&CK Navigator layer generator
│
├── tests/
│   └── attack-command-to-alert/    # 10 attack-to-alert triplet documents
│       ├── T1059.001_powershell_encoded_command.md
│       ├── T1003.001_lsass_memory_dump.md
│       ├── T1562.001_disable_windows_defender.md
│       ├── T1547.001_registry_run_keys.md
│       ├── T1110.003_password_spraying.md
│       ├── T1486_data_encrypted_for_impact.md
│       ├── T1558.003_kerberoasting.md
│       ├── T1566.001_phishing_malicious_attachment.md
│       ├── T1021.002_smb_admin_share_access.md
│       └── T1070.001_clear_windows_event_logs.md
│
├── navigator/
│   └── sigma-rules-coverage.json   # ATT&CK Navigator layer (import at attack.mitre.org)
│
├── examples/
│   └── how-to-import-each-siem.md  # Step-by-step SIEM import guide
│
├── .github/
│   └── workflows/
│       └── ci.yml                  # GitHub Actions CI pipeline
│
├── requirements.txt                # Python dependencies (pySigma + backends)
└── LICENSE                         # MIT License
```

---

## Quick Start — Convert a Rule

**Prerequisites:** Python 3.9+ with the pySigma stack.

```bash
# Clone the repository
git clone https://github.com/sahilsinghi/sigma-detection-rules.git
cd sigma-detection-rules

# Install dependencies
pip install -r requirements.txt

# Convert a single rule to all 4 backends
python scripts/convert.py rules/execution/T1059.001_powershell_encoded_command/rule.yml

# Convert every rule in the repository
python scripts/convert.py rules/

# The compiled outputs are written to each rule's compiled/ directory:
# rules/execution/T1059.001_powershell_encoded_command/compiled/splunk.spl
# rules/execution/T1059.001_powershell_encoded_command/compiled/sentinel.kql
# rules/execution/T1059.001_powershell_encoded_command/compiled/elastic.json
# rules/execution/T1059.001_powershell_encoded_command/compiled/wazuh.xml
```

**Example output (Splunk SPL) for T1059.001:**
```spl
Image="*\powershell.exe" CommandLine IN ("*-EncodedCommand*", "*-encodedcommand*", "* -enc *", "* -EC *", "*/enc *", "*/EncodedCommand*", "*-e *")
```

**Example output (Sentinel KQL) for T1059.001:**
```kql
DeviceProcessEvents
| where FolderPath endswith "\\powershell.exe"
| where ProcessCommandLine has_any ("-EncodedCommand", "-encodedcommand", " -enc ", " -EC ", "/enc ", "/EncodedCommand", "-e ")
```

---

## Importing Rules into Your SIEM

See **[examples/how-to-import-each-siem.md](examples/how-to-import-each-siem.md)** for complete step-by-step instructions for all four supported platforms.

| SIEM | Format | Import Method |
|------|--------|---------------|
| Splunk Enterprise Security | SPL (`compiled/splunk.spl`) | Saved Search / ES Correlation Search / REST API |
| Microsoft Sentinel | KQL (`compiled/sentinel.kql`) | Analytics Rules UI / ARM Template / API |
| Elastic Security | Lucene DSL (`compiled/elastic.json`) | Detection Rules UI / Fleet / Elastic API |
| Wazuh | XML (`compiled/wazuh.xml`) | `local_rules.xml` / `wazuh-logtest` validation |

---

## ATT&CK Navigator Coverage

The file `navigator/sigma-rules-coverage.json` is a pre-built ATT&CK Navigator layer that visualizes all 31 rules on the MITRE ATT&CK matrix.

**To view it:**
1. Go to [https://mitre-attack.github.io/attack-navigator/](https://mitre-attack.github.io/attack-navigator/)
2. Click **Open Existing Layer** → **Upload from local**
3. Select `navigator/sigma-rules-coverage.json`

The layer uses ATT&CK v14, colors techniques by detection confidence level (`critical` = red, `high` = orange, `medium` = yellow), and shows rule IDs in the matrix cells. It is regenerated automatically on every CI run via `scripts/export_navigator.py`.

---

## CI Pipeline

Every push to `main` or `master` that touches `rules/`, `scripts/`, or `requirements.txt` triggers the GitHub Actions CI workflow (`.github/workflows/ci.yml`), which:

1. Installs pySigma and all SIEM backends (pinned versions in `requirements.txt`)
2. Runs `python scripts/convert.py rules/` to compile every rule to all 4 backends
3. Verifies that all 4 compiled output files exist for every rule (fails if any are missing)
4. Validates the YAML schema of every rule (checks required fields: `title`, `id`, `status`, `description`, `tags`, `logsource`, `detection`, `level`)
5. Regenerates the ATT&CK Navigator layer via `scripts/export_navigator.py`

A failing CI build means either a rule has invalid Sigma syntax or a compiled output is missing. **No rule ships without passing all 4 backends.**

---

## False Positive Philosophy

Every rule in this repository includes a `falsepositives:` section in the Sigma YAML and a dedicated tuning section in the per-rule `README.md`. The governing principles are:

**Allowlist over threshold.** Reducing false positives by raising detection thresholds (e.g., "alert only after 100 events") delays detection and can allow an attacker to complete their objective before the threshold fires. Instead, each rule is tuned to identify the smallest possible set of behaviors that are legitimately malicious, and specific known-good processes are added to an explicit allowlist.

**Document, don't suppress.** When a legitimate tool (SCCM, Ansible, backup software) triggers a rule, the correct response is to add a named exception with a comment explaining why — not to weaken the rule globally. This preserves the detection's effectiveness against attackers who don't use the allowlisted tool.

**Level reflects confidence, not severity.** The `level` field in each rule reflects how likely a match is to be malicious (signal-to-noise), not how damaging the technique is. A `critical`-level rule (like LSASS memory dump) has near-zero false positive rate; a `medium`-level rule (like registry Run key writes) has known benign triggers from software installers that must be tuned per-environment.

---

## Wazuh Backend Note

There is no official pySigma backend for Wazuh as of mid-2024. The `wazuh.xml` files in each rule's `compiled/` directory are generated by a custom template engine inside `scripts/convert.py`. The engine:

- Extracts the Sigma detection logic (field names, values, conditions)
- Maps Sigma field names to Wazuh ECS-style decoded fields via the `_sigma_field_to_wazuh()` function
- Produces a valid Wazuh rule XML with PCRE2 field matchers, a MITRE ID tag, and a severity-mapped `level` attribute

**Field mapping table** (from `scripts/convert.py`):

| Sigma field | Wazuh field |
|-------------|-------------|
| `CommandLine` | `win.eventdata.commandLine` |
| `Image` | `win.eventdata.image` |
| `ParentImage` | `win.eventdata.parentImage` |
| `TargetObject` | `win.eventdata.targetObject` |
| `TargetFilename` | `win.eventdata.targetFilename` |
| `EventID` | `win.system.eventID` |
| `SourceImage` | `win.eventdata.sourceImage` |
| `TargetImage` | `win.eventdata.targetImage` |

The generated Wazuh rules use IDs in the range 100000–109999 (reserved for local custom rules) and require `decoded_as: json` (Wazuh's Sysmon/Windows decoder). See the import guide for deployment instructions.

---

## Definition of Done

- [x] 31 Sigma rules across 12 MITRE ATT&CK tactics
- [x] Every rule ships with: Sigma YAML + sample log (`.evtx.xml`) + compiled SPL/KQL/Elastic/Wazuh + per-rule README
- [x] Python converter (`scripts/convert.py`) — one command produces all 4 backend outputs
- [x] GitHub Actions CI — build fails if any rule fails to compile or any compiled output is missing
- [x] ATT&CK Navigator layer JSON (`navigator/sigma-rules-coverage.json`) — auto-regenerated on CI
- [x] 10 attack-command-to-alert test triplets (`tests/attack-command-to-alert/`)
- [x] SIEM import guide for all 4 platforms (`examples/how-to-import-each-siem.md`)
- [x] MIT licensed

---

## Resume Bullet

> Built a Sigma detection rules repository with 31 production-quality rules spanning 12 MITRE ATT&CK tactics; wrote a custom pySigma converter that compiles each rule to Splunk SPL, Sentinel KQL, Elastic DSL, and Wazuh XML in a single command, validated by GitHub Actions CI on every push.

---

## Author

Sahil Singhi | [github.com/sahilsinghi](https://github.com/sahilsinghi)
