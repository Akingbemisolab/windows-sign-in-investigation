# Windows Sign-In Investigation with KQL

**SOC portfolio project · Defensive authentication triage · Case SOC-001**

**Decision: no incident escalation on this evidence alone.** The published sample contained 44 failed and 135 successful host sign-ins. No failure was followed by a success for the same account and host within 30 minutes. Expanding the window to 120 minutes surfaced one pair, but the source address and logon type differed and the available domain-controller sample did not corroborate it.

This is a completed analysis of a third-party **synthetic training dataset**, not a real breach or production assignment. The observations were computed from source records, not created for the report.

## Review the case

| File | Purpose |
| --- | --- |
| [Analyst report](analyst-report.md) | Evidence, alternative explanations, disposition, and what would change it |
| [Timeline](timeline.csv) | Five authentication events for the account examined |
| [KQL queries](windows-sign-in.kql) | Counts, repetition check, time-bounded correlation, timeline, and directory pivot |
| [Computed evidence](results.json) | Machine-readable results of the offline analysis |
| [Reproduction script](analyze.py) | Verifies the inputs and reproduces the results using SQLite |
| [Host events](host_events.csv) / [directory events](directory_events.csv) | Original CC0 training tables |

## Reproduce the results without Azure

Download the repository and run `python3 analyze.py` from this folder. Python 3 and its standard library are sufficient. It verifies both source checksums, runs the analysis, and regenerates `results.json` and `timeline.csv`. The attached results were reproduced this way. The KQL version is included for a SIEM equivalent, but it was **not run in Azure** for this project.

## Run the equivalent KQL in an authorized lab

Load the two supplied CSVs into tables named `HostEvents` and `DirectoryEvents` in a Microsoft Kusto-compatible workspace that supports CSV ingestion. Use the same column names as the headers; map `logged_at` as datetime, `id` as long, `event_code` and `logon_type` as int, and `account_id`, `hostname`, `source_ip`, `client_ip`, and `failure_reason` as string. Only map columns present in each source. Other fields can be imported as strings. The source does not specify a timezone: use one consistent interpretation for both files and preserve the original clock values in the evidence. Set the query scope to include **March 10–12, 2025**, then run each numbered KQL block separately. These custom tables are not part of the Microsoft demo workspace.

**Expected checks:** 135 successes, 44 failures; 0 qualifying pairs at 30 minutes, 1 at 120 minutes, and 0 same-source pairs at 120 minutes.

## Sources

- [Windows Security, System and AD Event Log Test Set, v1](https://databasesample.com/datasets/windows-security-system-and-ad-event-log-test-set) (publisher labels it CC0 1.0). Original source IDs and the publisher's SHA-256 values are retained.
- Microsoft Learn: [4624 successful logon](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624), [4625 failed logon](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625), and [SecurityEvent KQL examples](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/queries/securityevent).
