#!/usr/bin/env python3
"""Validate the Sigma rule pack and its Splunk, Sentinel, and playbook mappings.

Checks performed for every rule:
  * required Sigma fields are present and well typed
  * rule id is a UUID and unique across the pack
  * level and status use allowed values
  * tags include at least one MITRE ATT&CK technique (attack.tNNNN[.NNN])
  * logsource defines a category, product, or service
  * detection defines a condition that references existing selections,
    uses balanced parentheses, and declares a timeframe when aggregating
  * a Splunk SPL query, a Sentinel KQL query, and a triage playbook exist

Usage:
    python tools/validate_rules.py [--rules rules] [--queries queries] [--playbooks playbooks]
"""

from __future__ import annotations

import argparse
import re
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_FIELDS = ("title", "id", "status", "description", "author", "date", "tags", "logsource", "detection", "level")
ALLOWED_LEVELS = {"informational", "low", "medium", "high", "critical"}
ALLOWED_STATUS = {"stable", "test", "experimental", "deprecated", "unsupported"}
ATTACK_TACTICS = {
    "reconnaissance", "resource_development", "initial_access", "execution", "persistence",
    "privilege_escalation", "defense_evasion", "credential_access", "discovery", "lateral_movement",
    "collection", "command_and_control", "exfiltration", "impact",
}
TECHNIQUE_RE = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")
TACTIC_RE = re.compile(r"^attack\.([a-z_]+)$")
AGGREGATION_RE = re.compile(r"\|\s*(count|sum|min|max|avg)\s*\(")
CONDITION_KEYWORDS = {"and", "or", "not", "of", "them", "all", "by"}
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


@dataclass
class Report:
    errors: list[str] = field(default_factory=list)
    rules_checked: int = 0

    def add(self, path: Path | str, message: str) -> None:
        self.errors.append(f"{path}: {message}")


def load_rule(path: Path, report: Report) -> dict | None:
    try:
        data = yaml.safe_load(path.read_text())
    except yaml.YAMLError as exc:
        report.add(path, f"invalid YAML: {exc}")
        return None
    if not isinstance(data, dict):
        report.add(path, "rule must be a YAML mapping")
        return None
    return data


def check_metadata(path: Path, rule: dict, report: Report) -> None:
    for key in REQUIRED_FIELDS:
        if key not in rule:
            report.add(path, f"missing required field '{key}'")
    if "level" in rule and rule["level"] not in ALLOWED_LEVELS:
        report.add(path, f"invalid level '{rule['level']}'")
    if "status" in rule and rule["status"] not in ALLOWED_STATUS:
        report.add(path, f"invalid status '{rule['status']}'")
    if "id" in rule:
        try:
            uuid.UUID(str(rule["id"]))
        except ValueError:
            report.add(path, f"id '{rule['id']}' is not a valid UUID")
    if "date" in rule and not DATE_RE.match(str(rule["date"])):
        report.add(path, f"date '{rule['date']}' must use YYYY-MM-DD")
    if "title" in rule and len(str(rule["title"])) > 120:
        report.add(path, "title is longer than 120 characters")


def check_tags(path: Path, rule: dict, report: Report) -> None:
    tags = rule.get("tags")
    if not isinstance(tags, list) or not tags:
        report.add(path, "tags must be a non-empty list")
        return
    techniques = 0
    for tag in tags:
        tag = str(tag)
        if TECHNIQUE_RE.match(tag):
            techniques += 1
            continue
        tactic = TACTIC_RE.match(tag)
        if tactic and tactic.group(1) in ATTACK_TACTICS:
            continue
        report.add(path, f"unrecognized tag '{tag}'")
    if techniques == 0:
        report.add(path, "no MITRE ATT&CK technique tag (attack.tNNNN)")


def check_logsource(path: Path, rule: dict, report: Report) -> None:
    logsource = rule.get("logsource")
    if not isinstance(logsource, dict) or not logsource:
        report.add(path, "logsource must be a non-empty mapping")
        return
    if not any(k in logsource for k in ("category", "product", "service")):
        report.add(path, "logsource must define category, product, or service")
    unknown = set(logsource) - {"category", "product", "service", "definition"}
    if unknown:
        report.add(path, f"unknown logsource keys: {sorted(unknown)}")


def selection_matches(name: str, identifiers: list[str]) -> bool:
    if "*" in name or "?" in name:
        pattern = "^" + re.escape(name).replace(r"\*", ".*").replace(r"\?", ".") + "$"
        return any(re.match(pattern, ident) for ident in identifiers)
    return name in identifiers


def check_condition_syntax(condition: str) -> str | None:
    """Return an error message when the condition text is malformed."""
    depth = 0
    for char in condition:
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                return "unbalanced closing parenthesis in condition"
    if depth:
        return "unbalanced opening parenthesis in condition"
    if condition.count("'") % 2 or condition.count('"') % 2:
        return "unbalanced quotes in condition"
    tokens = re.findall(r"[\w*?]+|\||>=|<=|>|<|==|!=|\(|\)", condition)
    if not tokens:
        return "empty condition"
    if tokens[0] in {"and", "or"} or tokens[-1] in {"and", "or", "not"}:
        return "condition starts or ends with a boolean operator"
    for left, right in zip(tokens, tokens[1:]):
        if left in {"and", "or"} and right in {"and", "or"}:
            return f"consecutive operators '{left} {right}' in condition"
    return None


def check_detection(path: Path, rule: dict, report: Report) -> None:
    detection = rule.get("detection")
    if not isinstance(detection, dict):
        report.add(path, "detection must be a mapping")
        return
    condition = detection.get("condition")
    if not condition or not isinstance(condition, str):
        report.add(path, "detection must define a string condition")
        return
    identifiers = [k for k in detection if k not in {"condition", "timeframe"}]
    if not identifiers:
        report.add(path, "detection defines no selections")
        return
    for ident in identifiers:
        if not isinstance(detection[ident], (dict, list)):
            report.add(path, f"selection '{ident}' must be a mapping or list")

    problem = check_condition_syntax(condition)
    if problem:
        report.add(path, problem)

    selection_part, _, aggregation_part = condition.partition("|")
    referenced_tokens = re.findall(r"[\w*?]+", selection_part)
    quantifiers = re.findall(r"\b(?:\d+|all)\s+of\s+([\w*?]+)", selection_part)
    for token in referenced_tokens:
        if token.lower() in CONDITION_KEYWORDS or token.isdigit():
            continue
        if not selection_matches(token, identifiers):
            report.add(path, f"condition references undefined selection '{token}'")
    for quantifier in quantifiers:
        if quantifier != "them" and not selection_matches(quantifier, identifiers):
            report.add(path, f"condition references undefined selection pattern '{quantifier}'")

    if aggregation_part:
        if not re.match(r"^\s*(count|sum|min|max|avg)\s*\([\w.]*\)\s*(by\s+[\w.,\s]+?)?\s*(>=|<=|>|<|==|!=)\s*\d+(\s+and\s+(count|sum|min|max|avg)\s*\([\w.]*\)\s*(by\s+[\w.,\s]+?)?\s*(>=|<=|>|<|==|!=)\s*\d+)*\s*$", aggregation_part):
            report.add(path, f"malformed aggregation expression '{aggregation_part.strip()}'")

    if AGGREGATION_RE.search(condition) and "timeframe" not in detection:
        report.add(path, "aggregation condition requires a timeframe")
    if "timeframe" in detection and not re.match(r"^\d+[smhd]$", str(detection["timeframe"])):
        report.add(path, f"invalid timeframe '{detection['timeframe']}'")


def parse_query_file(path: Path, marker: str) -> dict[str, str]:
    """Split a query file into {rule_name: query_text} using rule marker comments."""
    blocks: dict[str, str] = {}
    current = None
    lines: list[str] = []
    pattern = re.compile(rf"^\s*{re.escape(marker)}\s*rule:\s*(\S+)\s*$")
    for line in path.read_text().splitlines():
        match = pattern.match(line)
        if match:
            if current:
                blocks[current] = "\n".join(lines).strip()
            current, lines = match.group(1), []
        elif current is not None:
            lines.append(line)
    if current:
        blocks[current] = "\n".join(lines).strip()
    return blocks


def check_query_syntax(language: str, query: str) -> list[str]:
    problems = []
    if not query:
        return ["query is empty"]
    for opener, closer in (("(", ")"), ("[", "]")):
        if query.count(opener) != query.count(closer):
            problems.append(f"unbalanced '{opener}{closer}'")
    if query.count('"') % 2:
        problems.append("unbalanced double quotes")
    body = "\n".join(line for line in query.splitlines() if not line.strip().startswith(("--", "//"))).strip()
    if language == "splunk":
        if not re.match(r"^(\||index\s*=|sourcetype\s*=|tstats|datamodel)", body):
            problems.append("SPL query must start with a search command or index=")
    else:
        if not re.match(r"^[A-Za-z_]\w*", body):
            problems.append("KQL query must start with a table or function name")
        for line in body.splitlines()[1:]:
            stripped = line.strip()
            if stripped and not (stripped.startswith(("|", ")", ",")) or line[:1].isspace()):
                problems.append(f"KQL line does not continue a pipeline: '{stripped[:40]}'")
                break
    if body.rstrip().endswith("|"):
        problems.append("query ends with a trailing pipe")
    return problems


def collect_queries(directory: Path, suffix: str, marker: str, report: Report) -> dict[str, tuple[Path, str]]:
    queries: dict[str, tuple[Path, str]] = {}
    files = sorted(directory.glob(f"*{suffix}"))
    if not files:
        report.add(directory, f"no {suffix} query files found")
    for path in files:
        for name, text in parse_query_file(path, marker).items():
            if name in queries:
                report.add(path, f"duplicate query for rule '{name}'")
            queries[name] = (path, text)
    return queries


def validate(rules_dir: Path, queries_dir: Path, playbooks_dir: Path) -> Report:
    report = Report()
    rule_files = sorted(rules_dir.rglob("*.yml"))
    if not rule_files:
        report.add(rules_dir, "no rules found")
        return report

    splunk = collect_queries(queries_dir / "splunk", ".spl", "--", report)
    sentinel = collect_queries(queries_dir / "sentinel", ".kql", "//", report)

    seen_ids: dict[str, Path] = {}
    rule_names = set()
    for path in rule_files:
        rule = load_rule(path, report)
        if rule is None:
            continue
        report.rules_checked += 1
        check_metadata(path, rule, report)
        check_tags(path, rule, report)
        check_logsource(path, rule, report)
        check_detection(path, rule, report)

        rule_id = str(rule.get("id", ""))
        if rule_id in seen_ids:
            report.add(path, f"duplicate id also used in {seen_ids[rule_id].name}")
        seen_ids[rule_id] = path

        name = path.stem
        rule_names.add(name)
        for label, language, queries in (("Splunk", "splunk", splunk), ("Sentinel", "kql", sentinel)):
            if name not in queries:
                report.add(path, f"no {label} query mapped to this rule")
                continue
            query_path, text = queries[name]
            for problem in check_query_syntax(language, text):
                report.add(query_path, f"{name}: {problem}")

    for label, queries in (("Splunk", splunk), ("Sentinel", sentinel)):
        for name, (query_path, _) in queries.items():
            if name not in rule_names:
                report.add(query_path, f"{label} query references unknown rule '{name}'")

    playbooks = sorted(playbooks_dir.glob("*.md"))
    if not playbooks:
        report.add(playbooks_dir, "no playbooks found")
    playbook_text = "\n".join(p.read_text() for p in playbooks)
    for name in sorted(rule_names):
        if ("\x60" + name + "\x60") not in playbook_text:
            report.add(playbooks_dir, f"no playbook references rule '{name}'")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate Sigma rules and SIEM query mappings.")
    parser.add_argument("--rules", type=Path, default=ROOT / "rules")
    parser.add_argument("--queries", type=Path, default=ROOT / "queries")
    parser.add_argument("--playbooks", type=Path, default=ROOT / "playbooks")
    args = parser.parse_args(argv)

    report = validate(args.rules, args.queries, args.playbooks)
    if report.errors:
        print(f"FAILED: {len(report.errors)} problem(s) across {report.rules_checked} rule(s)")
        for error in report.errors:
            print(f"  - {error}")
        return 1
    print(f"OK: {report.rules_checked} rules validated with Splunk, Sentinel, and playbook mappings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
