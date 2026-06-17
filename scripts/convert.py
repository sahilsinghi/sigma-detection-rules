#!/usr/bin/env python3
"""
Sigma rule converter — wraps pySigma to produce Splunk SPL, Sentinel KQL,
Elastic Lucene, and Wazuh XML from a single Sigma YAML rule file.

Usage:
    python scripts/convert.py rules/execution/T1059.001_powershell_encoded_command/rule.yml
    python scripts/convert.py rules/  # convert all rules in a directory tree
"""

import argparse
import sys
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path
import yaml

try:
    from sigma.collection import SigmaCollection
    from sigma.rule import SigmaRule
    from sigma.backends.splunk import SplunkBackend
    from sigma.backends.microsoft365defender import KustoBackend
    from sigma.backends.elasticsearch import LuceneBackend
    from sigma.pipelines.splunk import splunk_windows_pipeline
    from sigma.pipelines.microsoft365defender import microsoft_365_defender_pipeline
    from sigma.pipelines.elasticsearch import ecs_windows
except ImportError as e:
    print(f"[ERROR] pySigma not installed: {e}")
    print("Run: pip install pysigma pysigma-backend-splunk pysigma-backend-microsoft365defender pysigma-backend-elasticsearch")
    sys.exit(1)


def load_rule(rule_path: Path) -> SigmaCollection:
    return SigmaCollection.from_yaml(rule_path.read_text(encoding="utf-8"))


def get_rule_meta(rule_path: Path) -> dict:
    with open(rule_path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def convert_splunk(rule: SigmaCollection) -> str:
    try:
        backend = SplunkBackend(processing_pipeline=splunk_windows_pipeline())
        results = backend.convert(rule)
        return results[0] if results else "# No output generated"
    except Exception:
        try:
            backend = SplunkBackend()
            results = backend.convert(rule)
            return results[0] if results else "# No output generated"
        except Exception as e:
            return f"# Conversion error: {e}"


def convert_sentinel_kql(rule: SigmaCollection) -> str:
    try:
        backend = KustoBackend(processing_pipeline=microsoft_365_defender_pipeline())
        results = backend.convert(rule)
        return results[0] if results else "// No output generated"
    except Exception:
        try:
            backend = KustoBackend()
            results = backend.convert(rule)
            return results[0] if results else "// No output generated"
        except Exception as e:
            return f"// Conversion error: {e}"


def convert_elastic(rule: SigmaCollection) -> str:
    try:
        backend = LuceneBackend(processing_pipeline=ecs_windows())
        results = backend.convert(rule)
        query = results[0] if results else "*"
        return _wrap_elastic_dsl(query)
    except Exception:
        try:
            backend = LuceneBackend()
            results = backend.convert(rule)
            query = results[0] if results else "*"
            return _wrap_elastic_dsl(query)
        except Exception as e:
            return f'{{"error": "Conversion error: {e}"}}'


def _wrap_elastic_dsl(lucene_query: str) -> str:
    import json
    dsl = {
        "query": {
            "query_string": {
                "query": lucene_query,
                "analyze_wildcard": True,
                "default_field": "*"
            }
        }
    }
    return json.dumps(dsl, indent=2)


def convert_wazuh(rule_meta: dict) -> str:
    """
    Generate a Wazuh XML rule from Sigma YAML metadata.
    No official pySigma backend exists for Wazuh; this is a best-effort
    template generator using the rule's detection logic as patterns.
    """
    title = rule_meta.get("title", "Sigma Detection")
    description = rule_meta.get("description", title)
    tags = rule_meta.get("tags", [])
    mitre_ids = [t.replace("attack.t", "T").upper() for t in tags if t.lower().startswith("attack.t")]

    # Generate a stable rule ID from the rule UUID (last 5 digits mapped to 100000-109999 range)
    rule_id_str = rule_meta.get("id", "00000")
    rule_id = 100000 + (int(rule_id_str.replace("-", "")[:5], 16) % 9999)

    detection = rule_meta.get("detection", {})
    patterns = _extract_patterns(detection)

    lines = ['<group name="sigma,custom">',
             f'  <!-- Sigma rule: {title} -->',
             f'  <!-- Technique: {", ".join(mitre_ids) if mitre_ids else "N/A"} -->',
             f'  <rule id="{rule_id}" level="10">',
             '    <decoded_as>json</decoded_as>']

    for field, pattern in patterns[:3]:  # Wazuh rules: keep it concise
        safe_pattern = re.escape(str(pattern)).replace(r"\*", ".*").replace(r"\?", ".")
        wazuh_field = _sigma_field_to_wazuh(field)
        lines.append(f'    <field name="{wazuh_field}" type="pcre2">(?i){safe_pattern}</field>')

    if not patterns:
        lines.append('    <field name="win.eventdata.commandLine" type="pcre2">(?i).*</field>')

    lines.append(f'    <description>Sigma: {title}</description>')

    for mid in mitre_ids:
        lines.append(f'    <mitre><id>{mid}</id></mitre>')

    if tags:
        group_val = ",".join(t.replace("attack.", "attack.") for t in tags if t.startswith("attack."))
        if group_val:
            lines.append(f'    <group>{group_val}</group>')

    lines.extend(['  </rule>', '</group>'])
    return "\n".join(lines)


def _sigma_field_to_wazuh(sigma_field: str) -> str:
    mapping = {
        "CommandLine": "win.eventdata.commandLine",
        "Image": "win.eventdata.image",
        "ParentImage": "win.eventdata.parentImage",
        "TargetObject": "win.eventdata.targetObject",
        "TargetFilename": "win.eventdata.targetFilename",
        "EventID": "win.system.eventID",
        "SourceImage": "win.eventdata.sourceImage",
        "TargetImage": "win.eventdata.targetImage",
        "DestinationHostname": "win.eventdata.destinationHostname",
        "QueryName": "win.eventdata.queryName",
        "DestinationPort": "win.eventdata.destinationPort",
        "User": "win.eventdata.user",
        "SubjectUserName": "win.eventdata.subjectUserName",
        "TargetUserName": "win.eventdata.targetUserName",
        "ProcessName": "win.eventdata.processName",
        "FileName": "win.eventdata.fileName",
        "ScriptBlockText": "win.eventdata.scriptBlockText",
    }
    base_field = sigma_field.split("|")[0]
    return mapping.get(base_field, f"win.eventdata.{base_field[0].lower()}{base_field[1:]}")


def _extract_patterns(detection: dict) -> list:
    patterns = []
    for key, val in detection.items():
        if key in ("condition", "timeframe"):
            continue
        if isinstance(val, dict):
            for field, pattern in val.items():
                if field in ("condition", "timeframe"):
                    continue
                if isinstance(pattern, list):
                    for p in pattern:
                        patterns.append((field, p))
                elif isinstance(pattern, str):
                    patterns.append((field, pattern))
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, dict):
                    for field, pattern in item.items():
                        if isinstance(pattern, list):
                            for p in pattern:
                                patterns.append((field, p))
                        else:
                            patterns.append((field, pattern))
    return patterns


def convert_rule(rule_path: Path, output_dir: Path | None = None, verbose: bool = True) -> dict:
    rule_meta = get_rule_meta(rule_path)
    rule = load_rule(rule_path)

    out_dir = output_dir or (rule_path.parent / "compiled")
    out_dir.mkdir(parents=True, exist_ok=True)

    results = {}

    # Splunk SPL
    spl = convert_splunk(rule)
    (out_dir / "splunk.spl").write_text(spl, encoding="utf-8")
    results["splunk"] = "OK" if not spl.startswith("# Conversion error") else "ERROR"

    # Sentinel KQL
    kql = convert_sentinel_kql(rule)
    (out_dir / "sentinel.kql").write_text(kql, encoding="utf-8")
    results["sentinel"] = "OK" if not kql.startswith("// Conversion error") else "ERROR"

    # Elastic DSL
    elastic = convert_elastic(rule)
    (out_dir / "elastic.json").write_text(elastic, encoding="utf-8")
    results["elastic"] = "OK" if "error" not in elastic.lower()[:30] else "ERROR"

    # Wazuh XML (custom generator — no official pySigma backend)
    wazuh = convert_wazuh(rule_meta)
    (out_dir / "wazuh.xml").write_text(wazuh, encoding="utf-8")
    results["wazuh"] = "OK"

    if verbose:
        status = " | ".join(f"{k}={v}" for k, v in results.items())
        print(f"[{'OK' if all(v == 'OK' for v in results.values()) else 'WARN'}] {rule_path.name}  {status}")

    return results


def convert_directory(rules_dir: Path, verbose: bool = True) -> int:
    rule_files = sorted(rules_dir.rglob("rule.yml"))
    if not rule_files:
        print(f"[WARN] No rule.yml files found under {rules_dir}")
        return 0

    errors = 0
    for rule_file in rule_files:
        result = convert_rule(rule_file, verbose=verbose)
        if any(v == "ERROR" for v in result.values()):
            errors += 1

    print(f"\nConverted {len(rule_files)} rules. Errors: {errors}")
    return errors


def main():
    parser = argparse.ArgumentParser(
        description="Convert Sigma rules to Splunk SPL, Sentinel KQL, Elastic DSL, and Wazuh XML"
    )
    parser.add_argument("path", help="Path to a rule.yml file or a directory containing rules")
    parser.add_argument("--output-dir", "-o", help="Override output directory for compiled files")
    parser.add_argument("--quiet", "-q", action="store_true", help="Suppress per-rule output")
    args = parser.parse_args()

    target = Path(args.path)
    output_dir = Path(args.output_dir) if args.output_dir else None

    if not target.exists():
        print(f"[ERROR] Path does not exist: {target}")
        sys.exit(1)

    if target.is_file():
        result = convert_rule(target, output_dir=output_dir, verbose=not args.quiet)
        errors = sum(1 for v in result.values() if v == "ERROR")
    elif target.is_dir():
        errors = convert_directory(target, verbose=not args.quiet)
    else:
        print(f"[ERROR] Not a file or directory: {target}")
        sys.exit(1)

    sys.exit(1 if errors > 0 else 0)


if __name__ == "__main__":
    main()
