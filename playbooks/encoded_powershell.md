# Playbook: Encoded PowerShell Command

**Rule:** `encoded_powershell_command`
**ATT&CK:** T1059.001 PowerShell, T1027 Obfuscated Files or Information

## Triage

1. Decode the Base64 payload offline. PowerShell encoded commands use UTF-16LE.
2. Review the parent process. Office applications, browsers, or script hosts spawning PowerShell are higher risk.
3. Check script block logging (Event ID 4104) for the decoded content and any follow-on commands.
4. Look for network connections from the PowerShell process to external addresses.

## Containment

- Isolate the host if the decoded command downloads or executes remote content, disables defenses, or establishes persistence.
- Block confirmed malicious domains, IPs, or hashes.

## Escalation

Escalate when the payload is malicious or the origin is a phishing attachment or exploited application.

## Closure

Record the decoded command, parent process chain, and any indicators added to block lists.
