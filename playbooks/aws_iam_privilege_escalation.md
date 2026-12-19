# Playbook: AWS IAM Privilege Escalation

**Rule:** `aws_iam_privilege_escalation`
**ATT&CK:** T1098.001 Account Manipulation: Additional Cloud Credentials

## Triage

1. Identify the calling principal, source IP, user agent, and the target user, role, or policy.
2. Confirm whether the change came from approved infrastructure automation or a change ticket.
3. Review the attached policy or new policy version for administrator or wildcard permissions.
4. For `CreateAccessKey`, check whether the key was created for a different user and whether it has been used.
5. Search CloudTrail for other actions by the same principal before and after the event, including disabling logging.

## Containment

- Revert unauthorized policy attachments or policy versions.
- Deactivate and delete unauthorized access keys.
- Revoke active sessions for the compromised principal if credentials were stolen.

## Escalation

Escalate when an unauthorized principal gained administrative permissions or when new credentials were used.

## Closure

Document the change, approvals checked, remediation, and any IAM permission review outcomes.
