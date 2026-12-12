# SOC-001: Windows Sign-In Triage

**Disposition:** Do not escalate as an incident on the available evidence.  
**Confidence:** High in the reported counts and timestamps; limited confidence about cause or attribution.  
**Scope:** The published dataset only. No accounts, systems, or live alerts were acted on.

## 1. Investigation objective

Determine whether a pattern of failed Windows logons followed by success merits incident escalation. Treat a successful logon after a failure as a correlation lead, not proof that the same actor used the same session or that an account was compromised.

The input comprised **443 host events** and **180 directory events**. The host sample runs from March 10, 2025 07:11:57 to March 12, 2025 02:52:07; the directory sample ends March 11 at 20:45:08. The publisher did not supply a time zone in these CSVs, so the report uses source clock times. The two event streams have different coverage and do not model a full environment.

## 2. Triage and threshold sensitivity

| Check | Result | Interpretation |
| --- | ---: | --- |
| Host authentication events | 179 | 135 successes (4624), 44 failures (4625); neither number is an alert by itself. |
| Failure reasons | 29 bad password; 9 expired password; 4 outside permitted hours; 2 disabled account | Different failure reasons require different validation; an expired password alone does not imply malicious activity. |
| Account/host combinations with at least two failures | 1 | Account 62 on HOST-8606 had two failures across the whole sample, not a short burst. |
| Failure followed by success, same account and host, within 30 minutes | 0 pairs | No match at the first-pass threshold. |
| Same check with a 120-minute window | 1 pair | One lower-confidence lead to review manually. |
| Also require a matching, nonblank source address within 120 minutes | 0 pairs | The broader match does not link to the same source. |

The time windows are analyst choices for this review, not vendor-recommended cutoffs. The join uses exact account ID and hostname with a strictly positive elapsed time. It counts event pairs, not unique incidents. A widened window can recover leads but can also link unrelated activity. The counts above can be reproduced with [the supplied script](analyze.py) and checked against [the results](results.json).

## 3. Case timeline and corroboration

The [complete authentication timeline for account 62](timeline.csv) includes activity on other hosts. These three events are the evidence for the HOST-8606 lead:

| Source row | Time on March 11 | Event | Logon type | Source | Recorded context |
| ---: | --- | --- | --- | --- | --- |
| 27 | 10:28:57 | 4625 failure | 2, interactive | 203.0.113.214 | Bad password |
| 238 | 15:06:44 | 4625 failure | 3, network | 192.0.2.155 | Expired password |
| 333 | 16:41:50 | 4624 success | 2, interactive | 203.0.113.69 | No failure reason applies |

The two failures were more than four hours apart and had different causes. The later success followed the expired-password failure by **95 minutes and 6 seconds**. The source address and type both changed between those two events. A directory pivot found **zero records for account 62** in the supplied directory file. That is no corroboration in this sample; it is not evidence that the domain controller never saw the account or that the account is safe. The timestamps and demo addresses are not indicators to block.

## 4. Decision and follow-up

The pattern is compatible with separate authentication attempts, including a normal interactive sign-in after a password issue, but the records do not establish the cause. There is no short burst, same-source match, or independent sign of account misuse in the data reviewed. Do not declare a compromise or authorize containment on this evidence.

In a real environment, a reasonable next step would be to check approved authentication and endpoint records for password resets, account ownership and privilege, and activity tied to the same session. Preserve source record IDs and align time zones before joining sources. Reopen or escalate if independent evidence ties the success to suspicious session activity, an unexpected privileged action, an unauthorized account change, or a source inconsistent with a verified business explanation. If evidence remains unavailable, record that limitation rather than marking the activity benign.

## 5. Handoff note

> Two failures for account 62 on HOST-8606 occurred hours apart. One later success matched the same account and host at 95m 06s, but it had a different source and logon type. No matching account record was found in the supplied directory sample. No incident escalation based on this evidence; preserve the three row IDs and seek session-level corroboration if similar activity appears.
