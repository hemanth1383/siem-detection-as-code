# Playbook: DNS Tunneling

**Rule:** `dns_tunneling_long_subdomains`
**ATT&CK:** T1071.004 Application Layer Protocol: DNS, T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol

## Triage

1. Identify the source host, parent domain, query volume, and sample queries.
2. Check domain registration age and reputation for the parent domain.
3. Look at query types. Heavy use of TXT or NULL records is common for tunneling tools.
4. Review the process on the endpoint that issued the queries, if endpoint DNS or EDR telemetry is available.
5. Rule out security products that encode hashes in DNS lookups.

## Containment

- Isolate the host if tunneling is confirmed.
- Sinkhole or block the parent domain on resolvers.
- Investigate the host for malware and data staging.

## Escalation

Escalate to incident response when tunneling is confirmed or sensitive data may have left the network.

## Closure

Record the domain, host, process, data volume estimate, and containment actions.
