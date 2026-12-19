# Playbook: Lateral Movement via PsExec or WMI

**Rules:** `lateral_movement_psexec_service`, `lateral_movement_wmi_remote_process`
**ATT&CK:** T1569.002 System Services: Service Execution, T1021.002 SMB/Windows Admin Shares, T1047 Windows Management Instrumentation

## Triage

1. Identify the destination host, the service name or child process, and the account used.
2. Find the source host. For PsExec, check logons of type 3 and connections to `ADMIN$`. For WMI, review DCOM and WMI activity logs.
3. Determine whether the account is an administrator and whether this remote execution fits its normal duties.
4. Inspect the command executed on the destination host and any files dropped there.

## Containment

- Isolate source and destination hosts if the activity is unauthorized.
- Disable the account used and remove installed services.
- Search for the same service name or command on other hosts.

## Escalation

Escalate when remote execution spreads to multiple hosts or uses privileged accounts outside change windows.

## Closure

Document hosts involved, commands executed, containment, and scope of the search for additional spread.
