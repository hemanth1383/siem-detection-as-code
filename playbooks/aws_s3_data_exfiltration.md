# Playbook: Suspicious S3 Bulk Download

**Rule:** `aws_s3_suspicious_bulk_download`
**ATT&CK:** T1530 Data from Cloud Storage

## Triage

1. Identify the principal, source IPs, buckets, and number of objects read.
2. Compare the volume and buckets with the principal's normal behavior.
3. Check whether the buckets contain sensitive data such as customer records, backups, or credentials.
4. Verify whether server access logging or data events show downloads to an external IP.
5. Look for preceding events such as new access keys, policy changes, or bucket policy modifications.

## Containment

- Disable the access keys or role sessions used for the download if unauthorized.
- Restrict bucket access with bucket policies or SCPs while investigating.
- Preserve CloudTrail and S3 access logs for the investigation window.

## Escalation

Escalate to incident response and data protection stakeholders when sensitive data was accessed by an unauthorized principal.

## Closure

Record the data scope, containment, and notifications required by the data owner.
