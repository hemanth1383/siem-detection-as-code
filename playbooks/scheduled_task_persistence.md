# Playbook: Scheduled Task Persistence

**Rule:** `persistence_scheduled_task_creation`
**ATT&CK:** T1053.005 Scheduled Task/Job: Scheduled Task

## Triage

1. Review the `schtasks /create` command line, including task name, action, trigger, and run-as account.
2. Check the parent process and the user who created the task.
3. Locate the task XML under `C:\Windows\System32\Tasks` and inspect the referenced binary or script.
4. Look for Security Event ID 4698 (scheduled task created) for corroboration.

## Containment

- Disable or delete the task if it is unauthorized and preserve its definition.
- Quarantine the payload referenced by the task.
- Investigate the host for other persistence such as Run keys or services.

## Escalation

Escalate when the task runs a suspicious payload or was created by a compromised account.

## Closure

Record the task definition, payload analysis, and remediation.
