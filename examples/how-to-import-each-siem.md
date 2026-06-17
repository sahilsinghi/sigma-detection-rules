# How to Import Sigma Rules into Each SIEM

This guide covers step-by-step import procedures for all four SIEM platforms supported by this repository. Every rule's compiled outputs live in `rules/<tactic>/<rule-folder>/compiled/`.

---

## Table of Contents

1. [Splunk Enterprise Security](#1-splunk-enterprise-security)
2. [Microsoft Sentinel](#2-microsoft-sentinel)
3. [Elastic Security](#3-elastic-security)
4. [Wazuh](#4-wazuh)

---

## 1. Splunk Enterprise Security

**Compiled format:** `compiled/splunk.spl`

Each `.spl` file contains a bare SPL search string (no `index=` prefix — you supply that). You can deploy these as **saved searches**, **ES correlation searches**, or via the **REST API**.

---

### Option A — Saved Search via Splunk Web UI

1. In Splunk Web, go to **Settings → Searches, Reports, and Alerts**.
2. Click **New Search**.
3. In the **Search** field, prefix the SPL with your index and time range:
   ```spl
   index=sysmon earliest=-24h
   Image="*\powershell.exe" CommandLine IN ("*-EncodedCommand*", "*-encodedcommand*", "* -enc *", "* -EC *")
   ```
4. Set **Schedule** to run on an interval (e.g., every 5 minutes with a 5-minute lookback window to avoid gaps).
5. Under **Alert Actions**, configure email, webhook (SOAR), or index-based actions.
6. Save with a descriptive name matching the rule (e.g., `Sigma - T1059.001 - PowerShell Encoded Command`).

---

### Option B — ES Correlation Search (Enterprise Security only)

Correlation searches in Splunk ES generate notable events in the Incident Review dashboard.

1. Navigate to **Enterprise Security → Configure → Content Management**.
2. Click **Create New Content → Correlation Search**.
3. Fill in:
   - **Name:** `Sigma - T1059.001 - PowerShell Encoded Command`
   - **Search:** Paste the SPL from `compiled/splunk.spl`, prefixed with index and time:
     ```spl
     index=sysmon earliest=-5m
     Image="*\powershell.exe" CommandLine IN ("*-EncodedCommand*", "*-encodedcommand*", "* -enc *", "* -EC *")
     ```
   - **Schedule:** Every 5 minutes
   - **Throttle:** 60 minutes per `host` field (prevents alert storms)
4. Under **Adaptive Response Actions**, add **Notable Event** with:
   - **Security Domain:** Endpoint
   - **Severity:** High (matches the Sigma rule `level`)
   - **Rule Name:** auto-populated from the search name
5. Save and enable the search.

---

### Option C — Bulk Import via REST API

Use this approach to deploy all 31 rules programmatically.

```bash
#!/bin/bash
# deploy_splunk.sh — deploys all compiled SPL files as saved searches

SPLUNK_HOST="https://splunk.corp.local:8089"
SPLUNK_USER="admin"
SPLUNK_PASS="changeme"
INDEX="sysmon"

for spl_file in rules/*/*/compiled/splunk.spl; do
  # Derive rule name from directory path
  rule_dir=$(dirname "$(dirname "$spl_file")")
  technique=$(basename "$rule_dir")
  search_name="Sigma - ${technique}"

  # Read SPL content
  spl_content=$(cat "$spl_file")
  full_search="index=${INDEX} earliest=-5m ${spl_content}"

  # Create saved search via REST
  curl -s -k -u "${SPLUNK_USER}:${SPLUNK_PASS}" \
    "${SPLUNK_HOST}/servicesNS/admin/search/saved/searches" \
    -d "name=${search_name}" \
    -d "search=${full_search}" \
    -d "cron_schedule=*/5 * * * *" \
    -d "is_scheduled=1" \
    -d "alert_type=number of events" \
    -d "alert_comparator=greater than" \
    -d "alert_threshold=0" \
    -d "action.email=1" \
    -d "action.email.to=soc@corp.local"

  echo "Deployed: ${search_name}"
done
```

---

### Option D — savedsearches.conf (for version-controlled deployment)

Add to `$SPLUNK_HOME/etc/apps/your_app/local/savedsearches.conf`:

```ini
[Sigma - T1059.001 - PowerShell Encoded Command]
search = index=sysmon earliest=-5m Image="*\powershell.exe" CommandLine IN ("*-EncodedCommand*", "*-encodedcommand*", "* -enc *", "* -EC *")
cron_schedule = */5 * * * *
enableSched = 1
counttype = number of events
relation = greater than
quantity = 0
alert_type = always
alert.severity = 3
dispatch.earliest_time = -5m
dispatch.latest_time = now

[Sigma - T1003.001 - LSASS Memory Dump]
search = index=sysmon earliest=-5m TargetImage="*\lsass.exe" GrantedAccess IN ("*0x1010*", "*0x1410*", "*0x1fffff*") NOT (SourceImage IN ("*\Windows\System32\*", "*\Windows\SysWOW64\*"))
cron_schedule = */5 * * * *
enableSched = 1
...
```

Restart Splunk or run `splunk reload deploy-server` after editing.

---

## 2. Microsoft Sentinel

**Compiled format:** `compiled/sentinel.kql`

Each `.kql` file contains a KQL query targeting Microsoft Defender for Endpoint (`DeviceProcessEvents`, `DeviceFileEvents`, `SecurityEvent`, etc.) or Azure Activity tables.

---

### Option A — Analytics Rule via Azure Portal (UI)

1. In the Azure portal, navigate to **Microsoft Sentinel → Analytics**.
2. Click **+ Create → Scheduled query rule**.
3. On the **General** tab:
   - **Name:** `[Sigma] T1059.001 - PowerShell Encoded Command`
   - **Description:** Copy from the rule's `description` field in `rule.yml`
   - **Severity:** Match the Sigma `level` (`critical` → High, `high` → Medium/High, `medium` → Medium)
   - **MITRE ATT&CK:** Select the matching technique (e.g., T1059.001 under Execution)
4. On the **Set rule logic** tab, paste the KQL from `compiled/sentinel.kql`:
   ```kql
   DeviceProcessEvents
   | where FolderPath endswith "\\powershell.exe"
   | where ProcessCommandLine has_any ("-EncodedCommand", "-encodedcommand", " -enc ", " -EC ", "/enc ", "/EncodedCommand", "-e ")
   ```
5. Set **Query scheduling**: Run every **5 minutes**, look up data from the last **5 minutes**.
6. Set **Alert threshold**: Generate alert when number of results is **Greater than 0**.
7. On the **Incident settings** tab, enable **Create incidents from alerts triggered by this analytics rule**.
8. Click **Review + create → Create**.

---

### Option B — ARM Template (Infrastructure-as-Code)

Save this as `sentinel-rule-T1059001.json` and deploy via Azure CLI:

```json
{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "contentVersion": "1.0.0.0",
  "parameters": {
    "workspaceName": { "type": "string" },
    "resourceGroupName": { "type": "string" }
  },
  "resources": [
    {
      "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
      "apiVersion": "2023-02-01-preview",
      "name": "[concat(parameters('workspaceName'), '/Microsoft.SecurityInsights/sigma-t1059001-', uniqueString(resourceGroup().id))]",
      "kind": "Scheduled",
      "properties": {
        "displayName": "[Sigma] T1059.001 - PowerShell Encoded Command",
        "description": "Detects PowerShell executing base64-encoded commands via -EncodedCommand or -enc flag.",
        "severity": "High",
        "enabled": true,
        "query": "DeviceProcessEvents\n| where FolderPath endswith \"\\\\powershell.exe\"\n| where ProcessCommandLine has_any (\"-EncodedCommand\", \"-encodedcommand\", \" -enc \", \" -EC \")",
        "queryFrequency": "PT5M",
        "queryPeriod": "PT5M",
        "triggerOperator": "GreaterThan",
        "triggerThreshold": 0,
        "tactics": ["Execution"],
        "techniques": ["T1059", "T1059.001"]
      }
    }
  ]
}
```

```bash
az deployment group create \
  --resource-group your-rg \
  --template-file sentinel-rule-T1059001.json \
  --parameters workspaceName=your-sentinel-workspace resourceGroupName=your-rg
```

---

### Option C — Sentinel Content Hub / Community

The Sigma rules in this repo can be converted to Sentinel's YAML format (`.yaml` solution templates) for submission to the [Azure Sentinel community repository](https://github.com/Azure/Azure-Sentinel). Each rule would map as follows:

- `title` → `name`
- `description` → `description`
- `level` → `severity`
- `tags` (ATT&CK) → `tactics` / `techniques`
- Compiled KQL → `query`

---

### Bulk Import via PowerShell (all 31 rules)

```powershell
# deploy_sentinel.ps1 — requires Az.SecurityInsights module
Connect-AzAccount
$WorkspaceId = "your-log-analytics-workspace-id"
$ResourceGroup = "your-resource-group"
$WorkspaceName = "your-sentinel-workspace"

Get-ChildItem -Path "rules" -Recurse -Filter "sentinel.kql" | ForEach-Object {
    $kqlContent = Get-Content $_.FullName -Raw
    $rulePath = $_.DirectoryName | Split-Path -Parent
    $ruleName = Split-Path $rulePath -Leaf

    $ruleParams = @{
        DisplayName      = "[Sigma] $ruleName"
        Query            = $kqlContent
        QueryFrequency   = (New-TimeSpan -Minutes 5)
        QueryPeriod      = (New-TimeSpan -Minutes 5)
        TriggerOperator  = "GreaterThan"
        TriggerThreshold = 0
        Severity         = "High"
        Enabled          = $true
    }

    New-AzSentinelAlertRule -ResourceGroupName $ResourceGroup `
        -WorkspaceName $WorkspaceName @ruleParams
    Write-Host "Deployed: $ruleName"
}
```

---

## 3. Elastic Security

**Compiled format:** `compiled/elastic.json`

Each `.json` file contains an Elastic Lucene DSL `query_string` object that can be imported into Kibana's Detection Rules engine.

---

### Option A — Kibana Detection Rules UI

1. In Kibana, navigate to **Security → Rules → Detection Rules (SIEM)**.
2. Click **Create new rule**.
3. Select **Custom query** as the rule type.
4. In the **Custom query** field, extract the Lucene query string from `compiled/elastic.json`:
   ```
   winlog.event_data.FolderPath:*\\powershell.exe AND (winlog.event_data.ProcessCommandLine:(*\-EncodedCommand* OR *\-encodedcommand* OR *\ \-enc\ * OR *\ \-EC\ *))
   ```
5. Set **Index patterns** to `logs-endpoint.events.*,winlogbeat-*,sysmon-*` (adjust to your data stream).
6. Set **Schedule**: every **5 minutes**, with a **5-minute look-back**.
7. On the **About rule** page:
   - **Name:** `[Sigma] T1059.001 - PowerShell Encoded Command`
   - **Description:** Paste from `rule.yml`
   - **Severity:** Match Sigma level (`critical` → Critical, `high` → High, `medium` → Medium)
   - **Risk score:** Assign a numeric risk score (critical=99, high=73, medium=47, low=21)
8. On the **Schedule rule** page, confirm the interval and look-back window.
9. Click **Create & enable rule**.

---

### Option B — Elastic API (bulk import)

```bash
#!/bin/bash
# deploy_elastic.sh — imports all compiled elastic.json rules via Kibana API

KIBANA_HOST="https://kibana.corp.local:5601"
KIBANA_USER="elastic"
KIBANA_PASS="changeme"
INDEX_PATTERN="logs-endpoint.events.*,winlogbeat-*"

for elastic_file in rules/*/*/compiled/elastic.json; do
  rule_dir=$(dirname "$(dirname "$elastic_file")")
  technique=$(basename "$rule_dir")

  # Extract the Lucene query string from the JSON
  query=$(python3 -c "
import json, sys
with open('$elastic_file') as f:
    data = json.load(f)
print(data['query']['query_string']['query'])
")

  # Create detection rule via Kibana API
  curl -s -k -u "${KIBANA_USER}:${KIBANA_PASS}" \
    -X POST "${KIBANA_HOST}/api/detection_engine/rules" \
    -H "kbn-xsrf: true" \
    -H "Content-Type: application/json" \
    -d "{
      \"type\": \"query\",
      \"language\": \"lucene\",
      \"query\": \"${query}\",
      \"index\": [\"${INDEX_PATTERN}\"],
      \"name\": \"[Sigma] ${technique}\",
      \"severity\": \"high\",
      \"risk_score\": 73,
      \"enabled\": true,
      \"interval\": \"5m\",
      \"from\": \"now-5m\",
      \"tags\": [\"Sigma\", \"ATT&CK\"]
    }"

  echo "Deployed: ${technique}"
done
```

---

### Option C — Fleet Integration / Elastic Agent

If you are using Elastic Agent with the Endpoint integration (formerly Elastic Endpoint Security), you can use the **prebuilt rules** workflow:

1. In Kibana **Security → Rules**, click **Load Elastic prebuilt rules and timeline templates**.
2. To add custom (Sigma-derived) rules, use Option A or B above — custom rules coexist with prebuilt rules.
3. For rules based on ECS (Elastic Common Schema), the compiled Lucene queries in `elastic.json` use `winlog.event_data.*` and `process.*` field mappings compatible with Elastic Agent's Windows integration.

---

### Importing the Elastic JSON directly (Kibana export format)

Kibana's Detection Rules UI supports bulk import of rules in Kibana's native `.ndjson` format (one JSON object per line). You can wrap each `elastic.json` query into the full Kibana rule schema and bulk-import:

```bash
# Convert elastic.json to Kibana NDJSON format
python3 - <<'EOF'
import json, glob, uuid
rules = []
for path in glob.glob("rules/*/*/compiled/elastic.json"):
    technique = path.split("/")[2]
    with open(path) as f:
        data = json.load(f)
    query = data["query"]["query_string"]["query"]
    rules.append({
        "type": "query",
        "language": "lucene",
        "query": query,
        "name": f"[Sigma] {technique}",
        "severity": "high",
        "risk_score": 73,
        "enabled": True,
        "interval": "5m",
        "from": "now-5m",
        "rule_id": str(uuid.uuid4()),
        "tags": ["Sigma", "ATT&CK"]
    })
with open("sigma_rules_kibana.ndjson", "w") as f:
    for rule in rules:
        f.write(json.dumps(rule) + "\n")
print(f"Exported {len(rules)} rules to sigma_rules_kibana.ndjson")
EOF
```

Then in Kibana: **Security → Rules → Import rules** → upload `sigma_rules_kibana.ndjson`.

---

## 4. Wazuh

**Compiled format:** `compiled/wazuh.xml`

Wazuh rules are XML files placed in the manager's rules directory. The compiled XML files in this repository use rule IDs in the range **100000–109999**, which is reserved for local custom rules and will not conflict with Wazuh's built-in rule IDs (1–99999).

---

### Prerequisites

- Wazuh Manager version 4.x or later
- Sysmon installed and configured on Windows agents, with Sysmon events forwarded to Wazuh
- Wazuh agent's `ossec.conf` configured to collect Windows Event Log / Sysmon channels

---

### Option A — Add rules to local_rules.xml (single rule)

1. On the Wazuh Manager, open the local rules file:
   ```bash
   sudo nano /var/ossec/rules/local_rules.xml
   ```
2. Copy the contents of a `compiled/wazuh.xml` file and paste inside the existing `<group>` tags, or create a new group. Example for T1059.001:
   ```xml
   <group name="sigma,custom">
     <!-- Sigma rule: PowerShell Encoded Command Execution -->
     <!-- Technique: T1059.001 -->
     <rule id="106943" level="10">
       <decoded_as>json</decoded_as>
       <field name="win.eventdata.image" type="pcre2">(?i)\\powershell\.exe</field>
       <field name="win.eventdata.commandLine" type="pcre2">(?i)\-EncodedCommand</field>
       <description>Sigma: PowerShell Encoded Command Execution</description>
       <mitre><id>T1059.001</id></mitre>
       <group>attack.t1059.001,attack.execution</group>
     </rule>
   </group>
   ```
3. Save the file.

---

### Option B — Deploy all 31 rules at once (recommended)

Use the provided shell script to concatenate all compiled Wazuh XML rules into a single custom rules file:

```bash
#!/bin/bash
# deploy_wazuh.sh — concatenates all sigma wazuh.xml files into one rules file

OUTPUT="/var/ossec/rules/sigma_rules.xml"
RULES_DIR="./rules"

echo '<group name="sigma,custom">' > "$OUTPUT"
echo "  <!-- Sigma Detection Rules — generated $(date) -->" >> "$OUTPUT"

for xml_file in "$RULES_DIR"/*/*/compiled/wazuh.xml; do
  technique=$(basename "$(dirname "$(dirname "$xml_file")")")
  echo "  <!-- ===== $technique ===== -->" >> "$OUTPUT"
  # Extract just the <rule> block(s), skipping the outer <group> wrapper
  grep -v "^<group" "$xml_file" | grep -v "^</group>" >> "$OUTPUT"
  echo "" >> "$OUTPUT"
done

echo '</group>' >> "$OUTPUT"
echo "Wrote $OUTPUT"
wc -l "$OUTPUT"
```

Run as root on the Wazuh Manager:
```bash
sudo bash deploy_wazuh.sh
```

---

### Step 2 — Validate rules with wazuh-logtest

Before restarting the manager, test each rule with a sample log:

```bash
# Start wazuh-logtest interactively
sudo /var/ossec/bin/wazuh-logtest

# Paste a sample Sysmon JSON event and press Enter twice
# For T1059.001, use a log like:
{
  "win": {
    "system": { "eventID": "1", "providerName": "Microsoft-Windows-Sysmon" },
    "eventdata": {
      "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      "commandLine": "powershell.exe -NonInteractive -WindowStyle Hidden -EncodedCommand JABjAD0A..."
    }
  }
}
```

Expected output:
```
**Phase 3: Completed filtering (rules).
       Rule id: '106943'
       Level: '10'
       Description: 'Sigma: PowerShell Encoded Command Execution'
```

If `wazuh-logtest` returns no rule match, check that:
- The JSON field names in the log exactly match the `<field name="...">` in the rule
- The Sysmon decoder is loading the log correctly (verify with `<decoded_as>json</decoded_as>`)

---

### Step 3 — Restart Wazuh Manager

```bash
sudo systemctl restart wazuh-manager

# Verify no errors in the manager log
sudo tail -100 /var/ossec/logs/ossec.log | grep -E "ERROR|WARNING"

# Confirm the sigma rules file loaded
sudo tail -100 /var/ossec/logs/ossec.log | grep "sigma_rules.xml"
```

---

### Step 4 — Custom rule ID ranges

The compiled Wazuh XML rules in this repository use the following ID ranges:

| Tactic | ID Range |
|--------|----------|
| Initial Access | 100000–100099 |
| Execution | 100100–100199 |
| Persistence | 100200–100299 |
| Privilege Escalation | 100300–100399 |
| Defense Evasion | 100400–100499 |
| Credential Access | 100500–100599 |
| Discovery | 100600–100699 |
| Lateral Movement | 100700–100799 |
| Collection | 100800–100899 |
| Command and Control | 100900–100999 |
| Exfiltration | 101000–101099 |
| Impact | 101100–101199 |

If you already have custom rules that occupy any of these IDs, edit the `id` attribute in the relevant `wazuh.xml` files before deploying.

---

### Step 5 — Configure Wazuh agent to collect Sysmon events

Ensure the Wazuh agent on each Windows host is configured to collect Sysmon operational logs. Add the following to `C:\Program Files (x86)\ossec-agent\ossec.conf`:

```xml
<ossec_config>
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Security</location>
    <log_format>eventchannel</log_format>
  </localfile>
</ossec_config>
```

Restart the Wazuh agent service after editing:
```powershell
Restart-Service -Name "Wazuh"
```

---

### Viewing Wazuh alerts in the Dashboard

1. Open the Wazuh Dashboard (Kibana-based UI).
2. Navigate to **Security Events → Threat Detection**.
3. Filter by `rule.groups: sigma` to show only Sigma-derived alerts.
4. Or filter by `rule.mitre.id: T1059.001` to show alerts for a specific ATT&CK technique.
5. Use the **MITRE ATT&CK** view in the Wazuh Dashboard to see technique coverage across your endpoints.

---

## Troubleshooting

| Symptom | Likely Cause | Fix |
|---------|-------------|-----|
| Splunk saved search returns no results | Wrong index name | Change `index=sysmon` to match your Sysmon data index |
| Sentinel KQL returns `Unknown table` | DeviceProcessEvents not populated | Confirm MDE is onboarded and sending data to Sentinel workspace |
| Elastic rule never fires | Wrong index pattern | Add `winlogbeat-*` or `logs-endpoint.events.process-*` to rule index list |
| Wazuh rule not matching | Field name mismatch | Run `wazuh-logtest` and inspect decoded fields; adjust `<field name="">` to match |
| Wazuh rule ID conflict | Existing custom rules | Renumber the conflicting rule IDs in `wazuh.xml` before deploying |
| CI fails on `convert.py` | pySigma version mismatch | Run `pip install -r requirements.txt` to use pinned versions |
