# Playbook: Password Spray and Account Lockouts

**Rule:** `entra_id_password_spray_lockouts`
**ATT&CK:** T1110.003 Brute Force: Password Spraying

## Triage

1. Identify the source IP, ASN, country, and the list of targeted accounts.
2. Check whether any targeted account later signed in successfully from the same IP or ASN.
3. Determine whether the IP is a shared corporate egress, VPN, or known attacker infrastructure.
4. Review conditional access results and legacy authentication protocols used in the attempts.

## Containment

- Block the source IP or ASN in conditional access named locations if it is not shared infrastructure.
- Reset passwords for any accounts that successfully authenticated from the spraying source.
- Enforce MFA for targeted accounts that do not have it.

## Escalation

Escalate when a targeted account was successfully accessed or when privileged accounts were targeted.

## Closure

Document targeted accounts, successful sign-ins checked, blocks applied, and user notifications.
