"""Tests for the detection rule pack and its validator."""

import shutil
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import validate_rules as vr  # noqa: E402

RULE_FILES = sorted((ROOT / "rules").rglob("*.yml"))
REQUIRED_COVERAGE = {
    "okta_impossible_travel",
    "entra_id_impossible_travel",
    "okta_mfa_fatigue_push_bombing",
    "kerberoasting_rc4_service_ticket_requests",
    "lsass_credential_dumping_process_access",
    "encoded_powershell_command",
    "aws_iam_privilege_escalation",
    "aws_s3_suspicious_bulk_download",
    "lateral_movement_psexec_service",
    "lateral_movement_wmi_remote_process",
    "persistence_scheduled_task_creation",
    "entra_id_password_spray_lockouts",
    "dns_tunneling_long_subdomains",
}


def load(path):
    return yaml.safe_load(path.read_text())


def test_pack_has_at_least_ten_rules():
    assert len(RULE_FILES) >= 10


def test_required_detections_are_present():
    assert REQUIRED_COVERAGE <= {p.stem for p in RULE_FILES}


def test_full_validation_passes():
    report = vr.validate(ROOT / "rules", ROOT / "queries", ROOT / "playbooks")
    assert report.errors == []
    assert report.rules_checked == len(RULE_FILES)


def test_cli_returns_zero():
    proc = subprocess.run([sys.executable, str(ROOT / "tools" / "validate_rules.py")], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout
    assert "OK: 13 rules" in proc.stdout


@pytest.mark.parametrize("path", RULE_FILES, ids=lambda p: p.stem)
def test_rule_schema(path):
    rule = load(path)
    for key in vr.REQUIRED_FIELDS:
        assert key in rule, f"{path.name} missing {key}"
    uuid.UUID(str(rule["id"]))
    assert rule["level"] in vr.ALLOWED_LEVELS
    assert rule["status"] in vr.ALLOWED_STATUS
    assert isinstance(rule["detection"], dict)
    assert "condition" in rule["detection"]


@pytest.mark.parametrize("path", RULE_FILES, ids=lambda p: p.stem)
def test_rule_has_attack_technique(path):
    tags = load(path)["tags"]
    assert any(vr.TECHNIQUE_RE.match(t) for t in tags), path.name


@pytest.mark.parametrize("path", RULE_FILES, ids=lambda p: p.stem)
def test_rule_logsource(path):
    logsource = load(path)["logsource"]
    assert set(logsource) & {"category", "product", "service"}


def test_rule_ids_are_unique():
    ids = [str(load(p)["id"]) for p in RULE_FILES]
    assert len(ids) == len(set(ids))


def test_every_rule_has_splunk_and_sentinel_queries():
    report = vr.Report()
    splunk = vr.collect_queries(ROOT / "queries" / "splunk", ".spl", "--", report)
    sentinel = vr.collect_queries(ROOT / "queries" / "sentinel", ".kql", "//", report)
    names = {p.stem for p in RULE_FILES}
    assert names == set(splunk)
    assert names == set(sentinel)


def test_every_playbook_has_triage_and_containment():
    playbooks = list((ROOT / "playbooks").glob("*.md"))
    assert len(playbooks) >= 8
    for playbook in playbooks:
        text = playbook.read_text()
        assert "## Triage" in text, playbook.name
        assert "## Containment" in text, playbook.name


# ------------------------------------------------------- negative test cases

@pytest.fixture
def broken_pack(tmp_path):
    rules = tmp_path / "rules"
    queries = tmp_path / "queries"
    playbooks = tmp_path / "playbooks"
    shutil.copytree(ROOT / "rules", rules)
    shutil.copytree(ROOT / "queries", queries)
    shutil.copytree(ROOT / "playbooks", playbooks)
    return rules, queries, playbooks


def find_rule(rules, stem):
    return next(rules.rglob(f"{stem}.yml"))


def test_detects_missing_technique_tag(broken_pack):
    rules, queries, playbooks = broken_pack
    path = find_rule(rules, "encoded_powershell_command")
    rule = load(path)
    rule["tags"] = ["attack.execution"]
    path.write_text(yaml.safe_dump(rule))
    errors = vr.validate(rules, queries, playbooks).errors
    assert any("no MITRE ATT&CK technique" in e for e in errors)


def test_detects_undefined_selection(broken_pack):
    rules, queries, playbooks = broken_pack
    path = find_rule(rules, "encoded_powershell_command")
    rule = load(path)
    rule["detection"]["condition"] = "selection_process and selection_missing"
    path.write_text(yaml.safe_dump(rule))
    errors = vr.validate(rules, queries, playbooks).errors
    assert any("undefined selection 'selection_missing'" in e for e in errors)


def test_detects_invalid_uuid_and_level(broken_pack):
    rules, queries, playbooks = broken_pack
    path = find_rule(rules, "kerberoasting_rc4_service_ticket_requests")
    rule = load(path)
    rule["id"] = "not-a-uuid"
    rule["level"] = "severe"
    path.write_text(yaml.safe_dump(rule))
    errors = vr.validate(rules, queries, playbooks).errors
    assert any("not a valid UUID" in e for e in errors)
    assert any("invalid level" in e for e in errors)


def test_detects_duplicate_ids(broken_pack):
    rules, queries, playbooks = broken_pack
    first = load(find_rule(rules, "encoded_powershell_command"))["id"]
    path = find_rule(rules, "lsass_credential_dumping_process_access")
    rule = load(path)
    rule["id"] = first
    path.write_text(yaml.safe_dump(rule))
    errors = vr.validate(rules, queries, playbooks).errors
    assert any("duplicate id" in e for e in errors)


def test_detects_missing_logsource(broken_pack):
    rules, queries, playbooks = broken_pack
    path = find_rule(rules, "dns_tunneling_long_subdomains")
    rule = load(path)
    rule["logsource"] = {}
    path.write_text(yaml.safe_dump(rule))
    errors = vr.validate(rules, queries, playbooks).errors
    assert any("logsource" in e for e in errors)


def test_detects_aggregation_without_timeframe(broken_pack):
    rules, queries, playbooks = broken_pack
    path = find_rule(rules, "okta_mfa_fatigue_push_bombing")
    rule = load(path)
    del rule["detection"]["timeframe"]
    path.write_text(yaml.safe_dump(rule))
    errors = vr.validate(rules, queries, playbooks).errors
    assert any("requires a timeframe" in e for e in errors)


def test_detects_missing_query_mapping(broken_pack):
    rules, queries, playbooks = broken_pack
    path = queries / "splunk" / "windows.spl"
    path.write_text(path.read_text().replace("-- rule: lateral_movement_wmi_remote_process", "-- removed"))
    errors = vr.validate(rules, queries, playbooks).errors
    assert any("no Splunk query mapped" in e for e in errors)


def test_detects_unbalanced_condition(broken_pack):
    rules, queries, playbooks = broken_pack
    path = find_rule(rules, "lateral_movement_psexec_service")
    rule = load(path)
    rule["detection"]["condition"] = "selection_event and (selection_service"
    path.write_text(yaml.safe_dump(rule))
    errors = vr.validate(rules, queries, playbooks).errors
    assert any("unbalanced" in e for e in errors)
