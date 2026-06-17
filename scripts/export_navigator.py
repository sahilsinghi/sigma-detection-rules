#!/usr/bin/env python3
"""
ATT&CK Navigator layer JSON exporter.
Reads all rule.yml files in the /rules/ directory tree and generates a
Navigator layer JSON showing coverage across techniques.

Usage:
    python scripts/export_navigator.py
    python scripts/export_navigator.py --output navigator/sigma-rules-coverage.json
"""

import argparse
import json
import re
from pathlib import Path
from collections import defaultdict
import yaml


NAVIGATOR_DOMAIN = "mitre-attack"
NAVIGATOR_VERSION = "4.9"
ATTACK_VERSION = "14"

TACTIC_SHORTNAME_MAP = {
    "initial-access": "initial-access",
    "execution": "execution",
    "persistence": "persistence",
    "privilege-escalation": "privilege-escalation",
    "defense-evasion": "defense-evasion",
    "credential-access": "credential-access",
    "discovery": "discovery",
    "lateral-movement": "lateral-movement",
    "collection": "collection",
    "command-and-control": "command-and-control",
    "exfiltration": "exfiltration",
    "impact": "impact",
}

SCORE_COLORS = {
    1: "#ffffb2",
    2: "#fecc5c",
    3: "#fd8d3c",
    4: "#f03b20",
    5: "#bd0026",
}


def load_rules(rules_dir: Path) -> list[dict]:
    rules = []
    for rule_file in sorted(rules_dir.rglob("rule.yml")):
        try:
            with open(rule_file, encoding="utf-8") as f:
                meta = yaml.safe_load(f)
            meta["_path"] = str(rule_file)
            rules.append(meta)
        except Exception as e:
            print(f"[WARN] Could not load {rule_file}: {e}")
    return rules


def extract_techniques(rule: dict) -> list[str]:
    tags = rule.get("tags", [])
    techniques = []
    for tag in tags:
        match = re.match(r"attack\.(t\d{4}(?:\.\d{3})?)", tag, re.IGNORECASE)
        if match:
            techniques.append(match.group(1).upper())
    return techniques


def extract_tactic(rule: dict) -> list[str]:
    tags = rule.get("tags", [])
    tactics = []
    for tag in tags:
        if tag.lower().startswith("attack.") and not re.match(r"attack\.t\d{4}", tag, re.IGNORECASE):
            tactics.append(tag.replace("attack.", "").lower())
    return tactics


def build_layer(rules: list[dict]) -> dict:
    technique_rules: dict[str, list[dict]] = defaultdict(list)

    for rule in rules:
        for tech_id in extract_techniques(rule):
            technique_rules[tech_id].append(rule)

    techniques_layer = []
    for tech_id, matched_rules in technique_rules.items():
        count = len(matched_rules)
        score = min(count, 5)
        color = SCORE_COLORS.get(score, "#fd8d3c")

        comment_lines = [f"Rules covering {tech_id}:"]
        for r in matched_rules:
            comment_lines.append(f"  - {r.get('title', 'Unknown')}")

        techniques_layer.append({
            "techniqueID": tech_id,
            "score": score,
            "color": color,
            "comment": "\n".join(comment_lines),
            "enabled": True,
            "metadata": [
                {"name": "rule_count", "value": str(count)},
                {"name": "sigma_repo", "value": "github.com/sahilsinghi/sigma-detection-rules"},
            ],
            "showSubtechniques": True,
        })

    total_techniques = len(technique_rules)
    total_rules = len(rules)

    layer = {
        "name": "Sahil Singhi — Sigma Detection Rules Coverage",
        "versions": {
            "attack": ATTACK_VERSION,
            "navigator": NAVIGATOR_VERSION,
            "layer": "4.5",
        },
        "domain": NAVIGATOR_DOMAIN,
        "description": (
            f"ATT&CK technique coverage for sigma-detection-rules repository. "
            f"{total_rules} rules covering {total_techniques} techniques. "
            f"github.com/sahilsinghi/sigma-detection-rules"
        ),
        "filters": {
            "platforms": ["Windows", "Linux", "macOS", "Network"],
        },
        "sorting": 3,
        "layout": {
            "layout": "side",
            "aggregateFunction": "max",
            "showID": True,
            "showName": True,
            "showAggregateScores": True,
            "countUnscored": False,
        },
        "hideDisabled": False,
        "techniques": techniques_layer,
        "gradient": {
            "colors": ["#ffffb2", "#bd0026"],
            "minValue": 0,
            "maxValue": 5,
        },
        "legendItems": [
            {"label": "1 rule", "color": "#ffffb2"},
            {"label": "2 rules", "color": "#fecc5c"},
            {"label": "3 rules", "color": "#fd8d3c"},
            {"label": "4 rules", "color": "#f03b20"},
            {"label": "5+ rules", "color": "#bd0026"},
        ],
        "metadata": [
            {"name": "author", "value": "Sahil Singhi"},
            {"name": "repo", "value": "github.com/sahilsinghi/sigma-detection-rules"},
            {"name": "total_rules", "value": str(total_rules)},
            {"name": "total_techniques", "value": str(total_techniques)},
        ],
        "links": [
            {"label": "Sigma Rules Repo", "url": "https://github.com/sahilsinghi/sigma-detection-rules"},
        ],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#1a1a2e",
        "selectTechniquesAcrossTactics": False,
        "selectSubtechniquesWithParent": False,
    }

    return layer


def print_summary(rules: list[dict], layer: dict) -> None:
    technique_count = len(layer["techniques"])
    tactic_counts: dict[str, int] = defaultdict(int)

    for rule in rules:
        for tactic in extract_tactic(rule):
            tactic_counts[tactic] += 1

    print(f"\nATT&CK Navigator Layer Summary")
    print(f"{'='*40}")
    print(f"Total rules:       {len(rules)}")
    print(f"Total techniques:  {technique_count}")
    print(f"\nRules per tactic:")
    for tactic, count in sorted(tactic_counts.items()):
        print(f"  {tactic:<30} {count}")


def main():
    parser = argparse.ArgumentParser(description="Export ATT&CK Navigator layer from Sigma rule metadata")
    parser.add_argument(
        "--rules-dir", default="rules",
        help="Root rules directory (default: rules/)"
    )
    parser.add_argument(
        "--output", "-o", default="navigator/sigma-rules-coverage.json",
        help="Output JSON path (default: navigator/sigma-rules-coverage.json)"
    )
    parser.add_argument("--quiet", "-q", action="store_true")
    args = parser.parse_args()

    repo_root = Path(__file__).parent.parent
    rules_dir = repo_root / args.rules_dir
    output_path = repo_root / args.output

    rules = load_rules(rules_dir)
    if not rules:
        print(f"[ERROR] No rule.yml files found in {rules_dir}")
        return 1

    layer = build_layer(rules)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(layer, indent=2), encoding="utf-8")

    if not args.quiet:
        print_summary(rules, layer)
        print(f"\n[OK] Navigator layer written to: {output_path}")

    return 0


if __name__ == "__main__":
    exit(main())
