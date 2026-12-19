# Playbook: Kerberoasting

**Rule:** `kerberoasting_rc4_service_ticket_requests`
**ATT&CK:** T1558.003 Steal or Forge Kerberos Tickets: Kerberoasting

## Triage

1. Identify the requesting account, source host, and the list of requested SPNs.
2. Check whether the requesting account normally performs service ticket requests in this volume. Service accounts and scanners often do.
3. Determine whether the targeted SPNs belong to privileged service accounts or accounts with passwords that have not been rotated recently.
4. Look for follow-on logons (Event ID 4624, logon type 3) using any of the targeted service accounts from unusual hosts.

## Containment

- If the request pattern is unauthorized, disable or reset the requesting account and isolate the source host.
- Rotate passwords for targeted service accounts, prioritizing privileged ones, and move them to group managed service accounts where possible.
- Consider enforcing AES for service accounts that still allow RC4.

## Escalation

Escalate when a targeted service account is later used from a new host, or when the requesting host shows other suspicious activity such as credential dumping.

## Closure

Record the SPNs reviewed, password rotation tickets, and any tuning applied for known scanners.
