# Playbook: LSASS Credential Dumping

**Rule:** `lsass_credential_dumping_process_access`
**ATT&CK:** T1003.001 OS Credential Dumping: LSASS Memory

## Triage

1. Capture the source process path, command line, parent process, hash, and signer from the process access event.
2. Verify whether the source process is a known security, backup, or monitoring agent that is missing from the filter list.
3. Check for related artifacts: dump files written to disk (`.dmp`), use of `procdump`, `comsvcs.dll` MiniDump through `rundll32`, or suspicious PowerShell.
4. Review subsequent authentications with accounts logged on to the host around the same time.

## Containment

- Isolate the host from the network if the source process is unsigned, runs from a user-writable path, or is otherwise unexplained.
- Reset passwords for accounts that had active sessions on the host, and revoke Kerberos tickets where possible.
- Preserve memory and disk evidence before remediation when the incident response team requests it.

## Escalation

Escalate to incident response for any confirmed dumping tool or when privileged accounts were present on the host.

## Closure

Document process details, containment, credential resets, and filter updates for legitimate agents.
