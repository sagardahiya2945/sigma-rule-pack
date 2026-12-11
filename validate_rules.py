#!/usr/bin/env python3
"""Validator for the Sigma rule pack.

Loads every rule in rules/ and checks it against the structural rules of
the Sigma specification (https://sigmahq.io) plus the conventions this
pack follows:

  * all required fields present (title, id, status, description,
    references, author, tags, logsource, detection, falsepositives, level)
  * id is a valid UUID and unique across the pack
  * level is one of informational/low/medium/high/critical
  * status is one of stable/test/experimental/deprecated/unsupported
  * at least one ATT&CK tactic tag and one ATT&CK technique tag, all
    well-formed (attack.<tactic> / attack.tNNNN(.NNN))
  * logsource declares at least one of category/product/service
  * detection contains a 'condition' and at least one named selection

Usage:
    python3 validate_rules.py [--rules-dir rules] [--quiet]

Exit code 0 means every rule passed; 1 means at least one error.
Requires PyYAML (pip install pyyaml).
"""

import argparse
import re
import sys
import uuid
from pathlib import Path

import yaml

REQUIRED_FIELDS = [
    "title",
    "id",
    "status",
    "description",
    "references",
    "author",
    "tags",
    "logsource",
    "detection",
    "falsepositives",
    "level",
]

VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}
VALID_STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}

# ATT&CK enterprise tactics as used in Sigma tags (underscores, not hyphens).
TACTICS = {
    "reconnaissance",
    "resource_development",
    "initial_access",
    "execution",
    "persistence",
    "privilege_escalation",
    "defense_evasion",
    "credential_access",
    "discovery",
    "lateral_movement",
    "collection",
    "command_and_control",
    "exfiltration",
    "impact",
}

TECHNIQUE_TAG_RE = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")


def load_rule(path):
    """Parse one rule file. Returns (rule_dict, error_or_None)."""
    try:
        with open(path, encoding="utf-8") as fh:
            rule = yaml.safe_load(fh)
    except yaml.YAMLError as exc:
        return None, f"YAML parse error: {exc}"
    if not isinstance(rule, dict):
        return None, "top-level YAML value is not a mapping"
    return rule, None


def validate_rule(rule):
    """Return a list of validation error strings (empty = valid)."""
    errors = []

    for field in REQUIRED_FIELDS:
        if field not in rule or rule[field] in (None, "", []):
            errors.append(f"missing or empty required field: {field}")
    if errors:
        # Further checks would mostly cascade; report the gaps and stop.
        return errors

    # id must be a parseable UUID
    try:
        uuid.UUID(str(rule["id"]))
    except (ValueError, AttributeError, TypeError):
        errors.append(f"id is not a valid UUID: {rule['id']!r}")

    if rule["level"] not in VALID_LEVELS:
        errors.append(
            f"invalid level {rule['level']!r} (expected one of {sorted(VALID_LEVELS)})"
        )
    if rule["status"] not in VALID_STATUSES:
        errors.append(
            f"invalid status {rule['status']!r} (expected one of {sorted(VALID_STATUSES)})"
        )

    # references must be a non-empty list of http(s) URLs
    refs = rule["references"]
    if not isinstance(refs, list) or not refs:
        errors.append("references must be a non-empty list")
    else:
        for ref in refs:
            if not isinstance(ref, str) or not ref.startswith(("http://", "https://")):
                errors.append(f"reference is not a URL: {ref!r}")

    # ATT&CK tags: at least one tactic tag and one technique tag, all valid
    tags = rule["tags"]
    if not isinstance(tags, list) or not tags:
        errors.append("tags must be a non-empty list")
    else:
        tactic_tags = []
        technique_tags = []
        for tag in tags:
            if not isinstance(tag, str) or not tag.startswith("attack."):
                errors.append(f"tag does not start with 'attack.': {tag!r}")
                continue
            suffix = tag[len("attack."):]
            if TECHNIQUE_TAG_RE.match(tag):
                technique_tags.append(tag)
            elif suffix in TACTICS:
                tactic_tags.append(tag)
            else:
                errors.append(
                    f"unrecognised ATT&CK tag {tag!r} (not a known tactic, "
                    "not a well-formed technique id)"
                )
        if not tactic_tags:
            errors.append("no ATT&CK tactic tag (e.g. attack.execution)")
        if not technique_tags:
            errors.append("no ATT&CK technique tag (e.g. attack.t1059.001)")

    # logsource must scope the rule somehow
    logsource = rule["logsource"]
    if not isinstance(logsource, dict) or not any(
        key in logsource for key in ("category", "product", "service")
    ):
        errors.append("logsource must define at least one of category/product/service")

    # detection must have a condition plus at least one named selection
    detection = rule["detection"]
    if not isinstance(detection, dict):
        errors.append("detection must be a mapping")
    else:
        if "condition" not in detection:
            errors.append("detection has no 'condition'")
        selections = [k for k in detection if k != "condition"]
        if not selections:
            errors.append("detection has no selection besides 'condition'")
        for name in selections:
            if not isinstance(detection[name], (dict, list)):
                errors.append(f"selection {name!r} is not a mapping or list")

    if not isinstance(rule["falsepositives"], list):
        errors.append("falsepositives must be a list")

    return errors


def collect_rules(rules_dir):
    return sorted(Path(rules_dir).glob("*.yml")) + sorted(Path(rules_dir).glob("*.yaml"))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Validate all Sigma rules in the pack.")
    parser.add_argument(
        "--rules-dir",
        default=str(Path(__file__).parent / "rules"),
        help="directory containing rule YAML files (default: ./rules)",
    )
    parser.add_argument("--quiet", action="store_true", help="only print failures")
    args = parser.parse_args(argv)

    paths = collect_rules(args.rules_dir)
    if not paths:
        print(f"No rule files found in {args.rules_dir}")
        return 1

    seen_ids = {}
    failed = 0
    for path in paths:
        rule, error = load_rule(path)
        if error:
            print(f"[FAIL] {path.name}: {error}")
            failed += 1
            continue
        errors = validate_rule(rule)
        rule_id = str(rule.get("id", ""))
        if rule_id in seen_ids:
            errors.append(
                f"duplicate id {rule_id} (also used by {seen_ids[rule_id]})"
            )
        else:
            seen_ids[rule_id] = path.name
        if errors:
            failed += 1
            print(f"[FAIL] {path.name}:")
            for err in errors:
                print(f"         - {err}")
        elif not args.quiet:
            print(f"[ OK ] {path.name} - {rule.get('title')}")

    print()
    print(f"{len(paths) - failed}/{len(paths)} rules valid, {failed} failed.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
