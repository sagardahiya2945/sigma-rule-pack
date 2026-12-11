"""Test suite for the Sigma rule pack.

Every rule in rules/ is parsed and checked for the structural contract
of the pack: required Sigma fields, unique UUIDs, well-formed MITRE
ATT&CK tags, a valid level, and a detection block with a selection and a
condition. A final group of tests guards the ATT&CK coverage of the
pack, so adding or removing rules cannot silently leave a tactic
uncovered.

Run:  python3 -m pytest tests/ -v     (needs: pip install pytest pyyaml)
"""

import re
import sys
import uuid
from pathlib import Path

import pytest
import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = PROJECT_ROOT / "rules"
sys.path.insert(0, str(PROJECT_ROOT))

from validate_rules import TACTICS, TECHNIQUE_TAG_RE, validate_rule  # noqa: E402

RULE_PATHS = sorted(RULES_DIR.glob("*.yml")) + sorted(RULES_DIR.glob("*.yaml"))

REQUIRED_FIELDS = {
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
}
VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}


def load(path):
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


RULES = {path.name: load(path) for path in RULE_PATHS}


def tactic_tags(rule):
    return {
        tag[len("attack."):]
        for tag in rule["tags"]
        if tag.startswith("attack.") and tag[len("attack."):] in TACTICS
    }


# ---------------------------------------------------------------- pack level

def test_rule_files_exist():
    assert len(RULE_PATHS) >= 15, f"expected at least 15 rules, found {len(RULE_PATHS)}"


def test_rule_ids_unique():
    ids = [str(rule["id"]) for rule in RULES.values()]
    assert len(ids) == len(set(ids)), "duplicate rule ids in the pack"


def test_every_rule_passes_validator():
    for name, rule in RULES.items():
        errors = validate_rule(rule)
        assert errors == [], f"{name}: {errors}"


# ------------------------------------------------------------- per-rule checks

@pytest.mark.parametrize("name", sorted(RULES))
def test_rule_parses_to_mapping(name):
    assert isinstance(RULES[name], dict)


@pytest.mark.parametrize("name", sorted(RULES))
def test_rule_has_required_fields(name):
    missing = REQUIRED_FIELDS - set(RULES[name])
    assert not missing, f"{name} is missing fields: {missing}"


@pytest.mark.parametrize("name", sorted(RULES))
def test_rule_id_is_valid_uuid(name):
    uuid.UUID(str(RULES[name]["id"]))  # raises ValueError if malformed


@pytest.mark.parametrize("name", sorted(RULES))
def test_rule_level_is_valid(name):
    assert RULES[name]["level"] in VALID_LEVELS


@pytest.mark.parametrize("name", sorted(RULES))
def test_rule_attack_tags_wellformed(name):
    tags = RULES[name]["tags"]
    assert tags, f"{name} has no tags"
    techniques = [t for t in tags if TECHNIQUE_TAG_RE.match(t)]
    tactics = tactic_tags(RULES[name])
    assert techniques, f"{name} has no ATT&CK technique tag"
    assert tactics, f"{name} has no ATT&CK tactic tag"
    for tag in tags:
        assert tag.startswith("attack."), f"{name}: bad tag {tag!r}"
        suffix = tag[len("attack."):]
        assert TECHNIQUE_TAG_RE.match(tag) or suffix in TACTICS, (
            f"{name}: unrecognised ATT&CK tag {tag!r}"
        )


@pytest.mark.parametrize("name", sorted(RULES))
def test_rule_detection_has_selection_and_condition(name):
    detection = RULES[name]["detection"]
    assert "condition" in detection, f"{name}: detection has no condition"
    selections = [k for k in detection if k != "condition"]
    assert selections, f"{name}: detection has no selection"
    # every identifier used in the condition must be a defined selection
    condition = str(detection["condition"])
    for token in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", condition):
        if token in {"and", "or", "not", "of", "all", "them", "1", "selection"}:
            continue
        assert token in detection, (
            f"{name}: condition references undefined selection {token!r}"
        )


@pytest.mark.parametrize("name", sorted(RULES))
def test_rule_logsource_is_scoped(name):
    logsource = RULES[name]["logsource"]
    assert any(k in logsource for k in ("category", "product", "service")), (
        f"{name}: logsource needs category, product or service"
    )
    assert logsource.get("product") == "windows" or "service" in logsource, (
        f"{name}: pack targets Windows logsources"
    )


# ------------------------------------------------------------- coverage checks

# Tactics this pack promises to cover (see coverage.md).
CORE_TACTICS = {
    "initial_access",
    "execution",
    "persistence",
    "privilege_escalation",
    "defense_evasion",
    "credential_access",
    "discovery",
    "lateral_movement",
    "command_and_control",
    "impact",
}


def rules_per_tactic():
    counts = {}
    for rule in RULES.values():
        for tactic in tactic_tags(rule):
            counts[tactic] = counts.get(tactic, 0) + 1
    return counts


def test_tactic_spread_minimum():
    counts = rules_per_tactic()
    assert len(counts) >= 8, f"pack covers only {len(counts)} tactics: {sorted(counts)}"
    missing = CORE_TACTICS - set(counts)
    assert not missing, f"core tactics with no rule: {missing}"


@pytest.mark.parametrize(
    "tactic", ["persistence", "defense_evasion", "credential_access", "execution"]
)
def test_high_value_tactics_have_multiple_rules(tactic):
    counts = rules_per_tactic()
    assert counts.get(tactic, 0) >= 2, (
        f"tactic {tactic} has only {counts.get(tactic, 0)} rule(s)"
    )


def test_technique_diversity():
    techniques = {
        tag for rule in RULES.values() for tag in rule["tags"] if TECHNIQUE_TAG_RE.match(tag)
    }
    assert len(techniques) >= 12, f"only {len(techniques)} distinct techniques covered"
