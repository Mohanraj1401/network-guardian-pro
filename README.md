# Network Guardian PRO

Network Guardian PRO is a host-based network monitoring and threat triage application. It samples TCP and UDP sockets, correlates visible process metadata, and stores observations and investigations in SQLite. Its authenticated dashboard runs on the monitored host.

## Features

- Live socket snapshots, PID and executable correlation, first-seen timestamps, and retained socket and process history.
- Explainable rules for watched destination ports, inferred outbound traffic, TCP listeners, repeated SYN observations, high process socket volume, IP reputation, and DNS patterns.
- IP and DNS allowlists, IP watch blocklists, configurable score cutoffs, and a minimum alert severity. Allowlisted remote IPs suppress socket rules. DNS allowlists match the specified domain and its subdomains.
- Optional AbuseIPDB lookup with cached confidence, report count, last report and country. Automatic public peer lookups are opt-in. [AbuseIPDB API documentation](https://docs.abuseipdb.com/#check-endpoint)
- Isolation Forest over prior snapshots, with decision scores and comparisons to baseline feature medians.
- Alert status, analyst notes, evidence, occurrence counts and investigation history.
- Daily and weekly exports for alerts or connection history in JSON, CSV and standalone HTML.
- DNS endpoint inference, manual resolution, optional Windows DNS Client event collection and authenticated telemetry submission.

## Architecture

```text
psutil / optional Windows DNS log → Monitor → Rules / Isolation Forest → SQLite
AbuseIPDB (optional) → Reputation cache → Rules
SQLite → Flask JSON API → Dashboard / downloads
```

The Waitress server and a background collector run in a single process. SQLAlchemy manages SQLite sessions and writes each snapshot and its alerts in one transaction. Bootstrap and Chart.js assets are served locally with their license notices. Controls and tables use browser-native HTML and JavaScript.

## Installation

Use a standard CPython 3.11 or 3.12 installation and run these commands from the project directory. The configuration script writes a random Flask secret to the local `.env` file. Run it once per installation.

### Windows PowerShell

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe scripts/configure.py
.\.venv\Scripts\python.exe run.py
```

If Python is installed under `python` instead of `py`, use `python -m venv .venv` for the first command.

### Linux

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python scripts/configure.py
.venv/bin/python run.py
```

Open [the local dashboard](http://127.0.0.1:8081) and select **Create account** with your email address and a password of at least 12 characters. Then sign in with the registered email and password. Registration is available only until the local account is created. Stop the process with Ctrl+C. Use one collector process per database file.

## Configuration

| Variable | Purpose |
| --- | --- |
| `NG_SECRET_KEY` | Random secret of at least 32 characters. Rotating it invalidates existing signed sessions. |
| `NG_PORT` | Loopback server port. Defaults to 8081. An existing environment value or `.env` entry overrides the default. |
| `NG_DATABASE` | Optional SQLite file path. Defaults to `instance/guardian.sqlite3`. |
| `NG_SECURE_COOKIE` | Set to 1 only when using HTTPS to reach the dashboard. |
| `ABUSEIPDB_API_KEY` | Optional API key. Add it to the local `.env` file or service environment. |

Restart after changing environment configuration. Save telemetry and detection preferences from **Settings**. Changes take effect on a subsequent sampling cycle. Configure the expected listener and remote port baselines for your machine before interpreting low-severity findings. The default port rules are starting points.

### Windows DNS query visibility

Enable **Microsoft-Windows-DNS-Client/Operational** in Event Viewer if permitted on the host. Grant the application account read access to that channel, then enable **Read Windows DNS Client events** in Settings. The dashboard displays collection availability. The reader uses the fixed Windows `wevtutil` executable and collects recent Event ID 3008 records in bounded batches. [Microsoft wevtutil reference](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil)

Linux deployments can submit names from an authorized resolver log integration to the telemetry endpoint described in [API.md](API.md). Port 53 socket observations on both platforms identify possible resolver endpoints. Manual resolution uses the host resolver and is labeled separately.

## Testing

Activate your virtual environment or use its interpreter directly.

```text
python -m pytest -q
```

Tests use temporary databases and synthetic sockets. DNS and AbuseIPDB network calls use mocks.

## Database and storage

| Table | Data |
| --- | --- |
| `monitoring_sessions` | Collector lifecycle and heartbeat |
| `snapshots` | Sample time, totals, baseline features and model results |
| `connections` | Local and remote endpoints, state, protocol, direction estimate and PID |
| `processes` | Name, PID, executable path, start time, status and connection count |
| `alerts` | Deduplicated rule evidence, risk, status and occurrence counts |
| `alert_events` | Investigation decisions and notes |
| `reputation_cache` | Cached public IP reputation |
| `dns_events` | DNS evidence with source and external event reference when available |
| `settings` | Monitoring preferences and the local account email and password hash |

The app initializes schema version 1 automatically, enables WAL and enforces foreign keys. Snapshot, DNS, and reputation retention defaults to seven days. Alerts and analyst notes are retained for investigation. SQLite can reuse freed space after retention cleanup. Stop the app before copying the database for a file-based backup, or use SQLite's online backup facility. Protect access to the database, its directory, exports, and `.env` with OS permissions.

## Screenshots

After signing in, capture **Overview** after at least two polls, **Live Connections** with a representative filter, and **Security Alerts** with the evidence panel open. Redact addresses, executable paths and analyst notes before sharing screenshots. The dashboard and reports show recorded application data.

## Troubleshooting and limitations

- **Startup reports a missing secret.** Run the configuration script or confirm that the process receives `NG_SECRET_KEY`.
- **Missing sockets, PIDs or paths.** Windows and Linux restrict visibility by account and process. Linux may silently omit inaccessible sockets. Use an account authorized for the desired visibility.
- **Unknown connection direction or short-lived sockets.** Direction is inferred from socket state, local listeners and port ranges. Polling can miss connections between samples. First seen is the first consecutive poll that observed a socket. Process history filtered by PID may span PID reuse.
- **DNS source unavailable.** Verify Event Viewer channel state and read permission. Apps with independent or encrypted DNS may bypass the observed source. Windows collection reads the most recent 250 matching events in a 15-minute lookback, so high event volume can leave gaps.
- **No reputation result.** With no key, lookups return a disabled state. The provider can also return unavailable or backoff. Reputation reflects third-party reports and should be confirmed in context.
- **No anomaly score.** The model requires 40 usable snapshots and at least five distinct feature vectors. Rule alerts continue while the baseline is forming or the model is unavailable.
- **Large reports.** Exports contain up to 10,000 matching records. JSON, HTML, and response headers mark truncation. Alert summaries cover deduplicated alerts last seen in the time window. The occurrence counter is lifetime per alert and can include earlier observations.
- **Sensitive local data.** Collect only on authorized hosts. The application uses one local analyst account and loopback HTTP by default. SQLite and exports contain sensitive telemetry and are readable by accounts with filesystem access. The app makes no firewall changes.

## Future improvements

Add Linux resolver adapters, cursor-based history pagination and exports, per-user investigation attribution, and schema migrations for future releases.
