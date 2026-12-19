# Playbook: Impossible Travel and MFA Fatigue

**Rules:** `okta_impossible_travel`, `entra_id_impossible_travel`, `okta_mfa_fatigue_push_bombing`
**ATT&CK:** T1078.004 Valid Accounts: Cloud Accounts, T1621 Multi-Factor Authentication Request Generation

## Triage

1. Identify the account, both source IPs, and the reported locations. Record timestamps in UTC.
2. Check whether either IP belongs to a known corporate VPN, cloud proxy, or mobile carrier gateway. Compare against the egress allow list.
3. Review the user agent, device ID, and ASN for each sign-in. A new device or hosting provider ASN raises confidence.
4. For MFA fatigue, count denied or timed-out pushes in the window and confirm whether an approval followed from a different IP or device.
5. Look for activity after the suspicious sign-in: new MFA factor enrollment, password reset, mailbox rule creation, OAuth app consent, or admin role assignment.

## Containment

- If compromise is likely, suspend the account or clear all sessions in Okta or Entra ID and force re-authentication.
- Revoke refresh tokens and reset the password after confirming the user's identity out of band.
- Remove any MFA factors or devices enrolled during the suspicious window.
- Block the source IP at the identity provider's network zone if it is not shared infrastructure.

## Escalation

Escalate to incident response when any of the following are true:

- The user denies the sign-in or the MFA prompts.
- Post-authentication changes were made to credentials, MFA, or mailbox rules.
- The account holds privileged roles.

## Closure

Document the decision, evidence links, and containment actions in the case. Tune the allow list only with a confirmed benign explanation.
