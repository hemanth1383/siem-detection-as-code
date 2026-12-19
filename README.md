# SIEM Detection-as-Code

A pack of MITRE ATT&CK-mapped Sigma detection rules with matching Splunk SPL and Microsoft Sentinel KQL queries, analyst triage playbooks, and a validation suite that runs in CI.

## Architecture

```mermaid
flowchart LR
    subgraph Sources["Log sources"]
        S1[Okta and Microsoft Entra ID]
        S2[Windows Security, System, and Sysmon]
        S3[AWS CloudTrail]
        S4[DNS logs]
    end
    Sources --> R["rules/<br/>Sigma YAML tagged with MITRE ATT&CK"]
    R --> Q1["queries/splunk/<br/>SPL searches"]
    R --> Q2["queries/sentinel/<br/>KQL queries"]
    R --> P["playbooks/<br/>triage, containment, escalation, closure"]
    R --> V[tools/validate_rules.py]
    Q1 --> V
    Q2 --> V
    P --> V
    V -->|all checks pass| OK[CI passes]
    V -->|schema, ATT&CK tag, mapping, or syntax errors| F[CI fails with a list of problems]
    Q1 --> D[Splunk correlation search]
    Q2 --> E[Sentinel analytics rule]
    P --> D
    P --> E
```

## Layout

```
rules/
  identity/     Okta and Microsoft Entra ID detections
  windows/      Windows Security, System, and Sysmon detections
  cloud/        AWS CloudTrail detections
  network/      DNS detections
queries/
  splunk/       SPL searches, one per rule
  sentinel/     KQL queries, one per rule
playbooks/      triage, containment, and escalation steps
tools/
  validate_rules.py
tests/
```

## ATT&CK coverage

| Rule | Platform | Tactic | Technique | Level |
| --- | --- | --- | --- | --- |
| `okta_impossible_travel` | Okta | Initial Access | T1078.004 Valid Accounts: Cloud Accounts | high |
| `entra_id_impossible_travel` | Entra ID | Initial Access | T1078.004 Valid Accounts: Cloud Accounts | high |
| `okta_mfa_fatigue_push_bombing` | Okta | Credential Access | T1621 Multi-Factor Authentication Request Generation | high |
| `entra_id_password_spray_lockouts` | Entra ID | Credential Access | T1110.003 Password Spraying | high |
| `kerberoasting_rc4_service_ticket_requests` | Windows Security | Credential Access | T1558.003 Kerberoasting | high |
| `lsass_credential_dumping_process_access` | Sysmon | Credential Access | T1003.001 LSASS Memory | high |
| `encoded_powershell_command` | Windows process creation | Execution, Defense Evasion | T1059.001 PowerShell, T1027 Obfuscated Files or Information | medium |
| `aws_iam_privilege_escalation` | AWS CloudTrail | Persistence, Privilege Escalation | T1098.001 Additional Cloud Credentials | medium |
| `aws_s3_suspicious_bulk_download` | AWS CloudTrail | Collection | T1530 Data from Cloud Storage | medium |
| `lateral_movement_psexec_service` | Windows System | Execution, Lateral Movement | T1569.002 Service Execution, T1021.002 SMB/Windows Admin Shares | high |
| `lateral_movement_wmi_remote_process` | Windows process creation | Execution, Lateral Movement | T1047 Windows Management Instrumentation | medium |
| `persistence_scheduled_task_creation` | Windows process creation | Persistence | T1053.005 Scheduled Task | medium |
| `dns_tunneling_long_subdomains` | DNS | Command and Control, Exfiltration | T1071.004 DNS, T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol | medium |

## Usage

```bash
pip install -r requirements.txt

# Validate every rule, query mapping, and playbook reference
python tools/validate_rules.py

# Run the test suite
python -m pytest -v
```

### Deploying a rule

1. Pick a rule from `rules/`, for example `rules/windows/lsass_credential_dumping_process_access.yml`.
2. Open the matching block marked `-- rule: lsass_credential_dumping_process_access` in `queries/splunk/windows.spl` or `// rule: lsass_credential_dumping_process_access` in `queries/sentinel/windows.kql`.
3. Adjust index, sourcetype, or table names to your environment and run the search over a representative time range to measure false positives.
4. Tune filters, schedule the search as a correlation search or analytics rule, and link the matching playbook from `playbooks/`.

Sigma rules can also be converted with sigma-cli if you prefer to generate queries directly from the YAML.

### Example rule

```yaml
title: Kerberoasting RC4 Service Ticket Requests
logsource:
    product: windows
    service: security
detection:
    selection:
        EventID: 4769
        TicketEncryptionType: '0x17'
        Status: '0x0'
    filter_machine_accounts:
        ServiceName|endswith: '$'
    filter_krbtgt:
        ServiceName: krbtgt
    condition: selection and not filter_machine_accounts and not filter_krbtgt | count(ServiceName) by TargetUserName > 5
    timeframe: 15m
level: high
```

## Validation

`tools/validate_rules.py` checks:

- Required Sigma fields, UUID rule IDs, and unique IDs
- Allowed `level` and `status` values
- At least one ATT&CK technique tag and valid tactic tags
- `logsource` defines a category, product, or service
- Detection conditions reference defined selections, have balanced parentheses, and aggregations declare a `timeframe`
- Every rule has a Splunk query, a Sentinel KQL query, and a playbook reference
- Basic query syntax: balanced brackets and quotes, expected starting command, no trailing pipe

Example failure output:

```
$ python tools/validate_rules.py
FAILED: 2 problem(s) across 13 rule(s)
  - rules/windows/encoded_powershell_command.yml: condition references undefined selection 'selection_missing'
  - rules/identity/okta_mfa_fatigue_push_bombing.yml: aggregation condition requires a timeframe
```

## Field names

Queries assume common add-on field names: Okta add-on fields for Splunk and a custom `Okta_CL` table in Sentinel, `azure:aad:signin` and `SigninLogs` for Entra ID, Sysmon for process events, `aws:cloudtrail` and `AWSCloudTrail`, and DNS logs. Rename fields to match your data model before scheduling.

## CI

`.github/workflows/ci.yml` installs dependencies, runs the validator, and runs pytest on every push and pull request.

## License

MIT
