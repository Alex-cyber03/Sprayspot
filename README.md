# Sprayspot

Sprayspot reads Microsoft Entra ID or Okta sign-in logs and reports password spraying: one source address failing sign-in against many accounts, with only a few attempts on each account, inside a time window.

It is a zero-dependency command-line tool for Python 3.10 and newer. The standard library does the parsing, the detection, and the report.

## Quickstart

```bash
pip install -e .
sprayspot samples/entra_signins.json
python -m sprayspot samples/okta_systemlog.json
```

Both commands print the same kind of report. `python -m sprayspot` works from a checkout when `src` is on `PYTHONPATH`, and after the editable install the `sprayspot` command is equivalent.

## CLI

```text
sprayspot [LOG ...] [--log-type auto|entra|okta] [--window-minutes N]
          [--min-accounts N] [--max-attempts-per-account N] [--json | --emit-sigma]
```

| Option | Default | Meaning |
| --- | --- | --- |
| `LOG` | stdin | JSON, NDJSON, or CSV sign-in exports. Repeat the argument to scan several files. `-` reads stdin. |
| `--log-type`, `--source` | `auto` | Force `entra` or `okta`, or detect each file from its field names. |
| `--window-minutes` | `60` | Length of the sliding window. |
| `--min-accounts` | `5` | Minimum distinct accounts one source must target inside that window. |
| `--max-attempts-per-account` | `3` | Maximum failures against any one account inside a qualifying window. |
| `--json` | off | Print the report as JSON. |
| `--emit-sigma` | off | Print a Sigma rule that uses the active thresholds, then exit. |

The process exits `0` when it writes a report, including when the report contains alerts. It exits `2` when the arguments or an input file cannot be read. `--json` and `--emit-sigma` cannot be combined. `--emit-sigma` does not read log files.

## Example

The sample exports are synthetic. They contain ordinary sign-ins, a single-account failure burst, a short near-miss, and one spray followed by a successful sign-in from the spraying address.

### Entra ID

```bash
sprayspot samples/entra_signins.json
```

```text
Scanned 34 sign-in events (25 failed, 9 succeeded) across 1 file.
Thresholds: window 60m, min accounts 5, max attempts/account 3.

Password spray alerts: 1

[HIGH] 203.0.113.80 (alert 1)
  window: 2026-06-15T14:00:00Z -> 2026-06-15T14:08:00Z
  distinct accounts: 8
  failed attempts: 9 (max 2, avg 1.12 per account)
  targeted accounts:
    - user01@example.com (1)
    - user02@example.com (1)
    - user03@example.com (2)
    - user04@example.com (1)
    - user05@example.com (1)
    - user06@example.com (1)
    - user07@example.com (1)
    - user08@example.com (1)
  post-spray successful sign-ins:
    - user05@example.com at 2026-06-15T14:15:00Z

Totals: 1 high, 0 medium.
```

`samples/entra_signins.csv` is the same activity. `203.0.113.50` fails only against `user01@example.com`, so it stays out of the report. `198.51.100.30` fails against three accounts, which is under the default minimum. Lowering the floor includes that near-miss and still leaves the single-account burst out:

```bash
sprayspot samples/entra_signins.json --min-accounts 3
```

### Okta

```bash
sprayspot samples/okta_systemlog.json
```

```text
Scanned 29 sign-in events (21 failed, 8 succeeded) across 1 file.
Thresholds: window 60m, min accounts 5, max attempts/account 3.

Password spray alerts: 1

[HIGH] 203.0.113.90 (alert 1)
  window: 2026-06-15T16:00:00Z -> 2026-06-15T16:05:00Z
  distinct accounts: 6
  failed attempts: 6 (max 1, avg 1.00 per account)
  targeted accounts:
    - user21@example.com (1)
    - user22@example.com (1)
    - user23@example.com (1)
    - user24@example.com (1)
    - user25@example.com (1)
    - user26@example.com (1)
  post-spray successful sign-ins:
    - user24@example.com at 2026-06-15T16:20:00Z

Totals: 1 high, 0 medium.
```

`samples/okta_systemlog.csv` matches the JSON export. `203.0.113.60` is the single-account burst. `198.51.100.70` targets four accounts, one under the default minimum.

### JSON

`--json` prints scan totals, the thresholds that were used, and one object per alert. Account names are sorted. `avg_attempts_per_account` is rounded to two decimal places. A follow-up success lists the account, the time, and the spraying address.

```bash
sprayspot samples/entra_signins.json --json
```

```json
{
  "alerts": [
    {
      "accounts": [
        "user01@example.com",
        "user02@example.com",
        "user03@example.com",
        "user04@example.com",
        "user05@example.com",
        "user06@example.com",
        "user07@example.com",
        "user08@example.com"
      ],
      "attempts_per_account": {
        "user01@example.com": 1,
        "user02@example.com": 1,
        "user03@example.com": 2,
        "user04@example.com": 1,
        "user05@example.com": 1,
        "user06@example.com": 1,
        "user07@example.com": 1,
        "user08@example.com": 1
      },
      "avg_attempts_per_account": 1.12,
      "distinct_accounts": 8,
      "max_attempts_per_account": 2,
      "post_spray_successes": [
        {
          "source_ip": "203.0.113.80",
          "timestamp": "2026-06-15T14:15:00Z",
          "username": "user05@example.com"
        }
      ],
      "severity": "high",
      "source_ip": "203.0.113.80",
      "total_failures": 9,
      "window_end": "2026-06-15T14:08:00Z",
      "window_start": "2026-06-15T14:00:00Z"
    }
  ],
  "summary": {
    "alert_count": 1,
    "events_scanned": 34,
    "failed_attempts": 25,
    "files_read": 1,
    "high_severity_alerts": 1,
    "successful_signins": 9
  },
  "thresholds": {
    "max_attempts_per_account": 3,
    "min_accounts": 5,
    "window_minutes": 60
  }
}
```

## Detection

Failures are grouped by source address. For each address, sprayspot inspects every span of failures that lasts at most `--window-minutes`. A span is a spray window when both of these hold:

- It targets at least `--min-accounts` distinct accounts.
- No account inside the span has more than `--max-attempts-per-account` failures.

The second rule is what separates spraying from brute force. Twenty failures against one account do not qualify. A wide attack also stays quiet when every span that reaches the account minimum breaks the per-account cap. The scan walks forward from every failure and stops a span when the next failure would break the per-account cap. An earlier single-account burst on the same address therefore does not hide a later spray that fits in its own window. Failures from that burst that still sit under the cap, and fall inside the spray's window, are part of the campaign.

Qualifying failures from the same address are merged into one campaign when the gap between them is within the window. The reported time range is the first and last of those failures. Counts cover every failure that sat in a qualifying span. Overlapping spans can make the campaign's aggregate maximum higher than the per-window cap; the cap is applied to each span, and the report shows the combined activity.

Severity is `high` when that same source address successfully signs in to a targeted account after that account's first failure in the campaign. Severity stays `medium` when there is no such success. A shared egress address can produce this follow-up during ordinary use, so confirm the source before treating the alert as a compromise.

Every recognized non-success is a failed attempt. Entra ID error code `0` and Okta results `SUCCESS` and `ALLOW` are successes. User names are compared case-insensitively.

## Log formats

Automatic detection looks at field names, once per file. A Graph-style Entra export and an Okta System Log can be passed in the same command.

Entra ID accepts:

- a JSON array of sign-in objects
- newline-delimited JSON
- an export shaped as `{"value": [...]}`
- a CSV with a header row

The parser reads `createdDateTime`, `TimeGenerated`, or `Date (UTC)` for the time; `userPrincipalName` for the account; `ipAddress` for the source; and `status.errorCode`, `ResultType`, or a `Status` of `Success` or `Failure` for the outcome.

Okta accepts a JSON array, newline-delimited JSON, or CSV. Sign-in rows are `user.session.start`, `user.authentication.sso`, `user.authentication.auth_via_ad_agent`, `user.authentication.auth_via_radius`, and `user.authentication.auth_via_richclient`. Other event types are ignored. A row with no event type is kept, so a CSV that is already limited to sign-ins still works. The account is `actor.alternateId`, the source is `client.ipAddress`, the time is `published`, and the outcome is `outcome.result`.

Timestamps may be ISO-8601 with `Z` or a numeric offset (including the 7-digit fraction Entra exports use), `YYYY-MM-DD HH:MM:SS`, or `MM/DD/YYYY` with a 24-hour or AM/PM time. Values without a zone are read as UTC. Rows that lack an account, a source address, a time, or an outcome are skipped.

## Sigma rules

`rules/entra_password_spray.yml` and `rules/okta_password_spray.yml` are ready-to-use rules at the default thresholds (5 accounts, 3 attempts each, 60 minutes).

```bash
sprayspot --emit-sigma --source entra --window-minutes 15 --min-accounts 8 --max-attempts-per-account 2
```

With `--log-type auto` the command prints the Entra rule, a `---` document separator, and the Okta rule. The description, `timeframe`, count threshold, and `sprayspot-*` comments all follow the active numbers.

Sigma's grouped count is the distinct-account floor. The per-account cap does not fit in that aggregation, so the rule states it in the description and in:

```text
# sprayspot-window-minutes: 60
# sprayspot-min-accounts: 5
# sprayspot-max-attempts-per-account: 3
```

Keep that cap when translating the rule. Without it, a brute-force burst against several accounts looks like spraying.

## Tests

```bash
python -m unittest
pytest
```

`python -m unittest` is enough; the suite does not import anything outside the standard library. `pytest` collects the same tests when it is installed (`pip install -e ".[dev]"`).

The tests cover Entra and Okta JSON, NDJSON, and CSV parsing, format detection, the sliding window, spray detection, single-account and per-account brute-force exclusion, follow-up success, text and JSON reports on every sample, and Sigma output.

## License

MIT. Copyright (c) 2026 Sprayspot contributors.
