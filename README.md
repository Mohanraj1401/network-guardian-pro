# Network Guardian PRO

Network Guardian PRO is a host-based network monitoring and threat triage application. It samples TCP and UDP sockets, correlates visible process metadata, and stores observations and investigations in SQLite. Run it locally on a monitored computer or deploy a hosted dashboard that receives samples from authorized collectors.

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

Local mode uses Waitress and a background collector in one process. Hosted mode uses Gunicorn and a separate collector on the monitored computer. Each hosted account has its own telemetry database, and the application selects that database from the authenticated identity. SQLAlchemy writes each snapshot and its alerts in one transaction. Bootstrap and Chart.js assets are served locally with their license notices.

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

## Deploy on Render

### Connect the existing `guardianpro` service

1. In the [Render Dashboard](https://dashboard.render.com/), open **guardianpro → Settings**. Confirm the connected Git provider repository is `Mohanraj1401/network-guardian-pro`, the branch is `main`, and **Root Directory** is blank so the build runs from the repository root.
2. Compare the existing build and start commands with [render.yaml](render.yaml). Replace the obsolete `dashboard.webapp:app` target with the complete Gunicorn command below. Set the health check path to `/healthz`.
3. Set **Auto-Deploy → After CI Checks Pass**. GitHub Actions runs on pushes and pull requests targeting `main`. Render builds and deploys commits automatically after the checks pass. Check that the service has no build filters that exclude changes you want to deploy. [Render automatic deployments](https://render.com/docs/deploys#automatic-deploys)
4. Set `NG_DATABASE` to the Free instance path in the table below and keep the existing `NG_SECRET_KEY`. Add missing values through Render's **Environment** tab.
5. In **Events** or **Deploys**, confirm that the deploy uses the same commit SHA as the successful GitHub check. If the corrected settings do not queue a deploy on their own, select **Manual Deploy → Deploy latest commit** once. Later pushes use the automatic workflow. When the service shows **Live**, open the HTTPS URL shown in its dashboard and check `/healthz`.

**Build command**

```sh
python -m pip install -r requirements.txt && python -m pip check
```

**Start command**

```sh
gunicorn --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 60 --no-control-socket wsgi:app
```

The [Blueprint](render.yaml) names the existing Free `guardianpro` service and selects `main`. If the service is already Blueprint-managed, sync its existing Blueprint. For a dashboard-managed service, update its settings in place. Render Free can spin down when idle, and SQLite data can be lost on restart, spin-down, or redeploy. Use the Free deployment for demonstrations and keep any long-term telemetry in a separate installation. [Render Free limits](https://render.com/docs/free)

### Verify the deployed dashboard

Check that `GET /healthz` returns `{"status":"ok"}`. Register with your full name, email, and password, then sign in. The browser needs the Windows collector to read system-wide connection and process information.

1. On a Windows computer you are authorized to monitor, open **My account → Download Windows setup**.
2. Extract the ZIP and open **Install Collector.cmd**. The one-time setup requires a full Windows Python installation with the `py` launcher (Python 3.12 recommended). The setup installs the collector for the current Windows user and registers the button's link handler.
3. Return to **My account** and select **Connect this computer**. Allow the browser to open Network Guardian PRO. Confirm the destination account shown in the Windows prompt. If the browser did not open the collector, use the **Open Windows collector** link on the page.
4. Keep the collector window open. Overview updates after the first sample. Click **Stop monitoring** in the Windows app to stop sending, or **Disconnect computer** on the website to revoke the connection from your account.

The website and collector handle the connection credential automatically. A successful connection replaces the previous collector for that account. Linux and macOS collectors can still use the developer API and `scripts/collector.py` with a credential supplied through `NG_COLLECTOR_TOKEN`. See [API.md](API.md).

The hosted dashboard has no network data until a collector sends a sample. It does not sample the hosting environment. The collector sends socket endpoints, protocol, state, direction estimate, and available process IDs and names. It omits executable paths and event-log query names. It sends up to 1,000 sockets per sample, at intervals of about 65 seconds. A hosted account retains up to 300 snapshots, 3,000 alerts, 5,000 DNS events, and 10,000 investigation notes. Time-based retention can shorten the history further.

### Render environment

| Variable | Value |
| --- | --- |
| `NG_HOSTED` | Required. The Blueprint sets `1`. |
| `NG_DATABASE` | Required. On Render Free, set `/tmp/network-guardian/guardian.sqlite3`. |
| `NG_SECRET_KEY` | Required. Render generates this automatically from the Blueprint. |
| `RENDER_EXTERNAL_HOSTNAME` and `PORT` | Supplied by Render. |
| `PYTHON_VERSION` | Supplied by the Blueprint. |
| `NG_PUBLIC_HOST` | Optional custom domain, without scheme or path. Required for non-Render hosting without `RENDER_EXTERNAL_HOSTNAME`. |
| `ABUSEIPDB_API_KEY` | Optional. Add through the Environment tab. Hosted IP checks are manual and share the provider quota. |

The hosted app sets secure cookies and HSTS. Keep Gunicorn behind Render’s HTTPS proxy and keep one worker and one instance. Check Render’s logs and health events when a deployment fails. Hosted domain lookups send the domain to a fixed public DNS resolver. The country field comes from AbuseIPDB. Password reset and verification emails require an email provider and are currently unavailable.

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
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m bandit -q -r app scripts run.py wsgi.py
python -m pip_audit --local --strict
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
| `settings` | Monitoring preferences |
| `accounts` | Account details, Argon2id hashes and collector token digests |
| `web_sessions` | Server-side session digests and expiration |
| `collector_pairing_tickets` | Short-lived, one-time Windows connection requests linked to the signed-in session |

The app initializes or upgrades to schema version 3 automatically, enables WAL, and enforces foreign keys. A version 1 local account is migrated in place, and its scrypt hash is upgraded to Argon2id on the next successful sign-in. Local snapshot, DNS, and reputation retention defaults to seven days. Hosted telemetry is stored separately from the account database and subject to the hosted limits above.

Create a backup with `python scripts/backup.py /var/data/guardian.sqlite3 /path/to/new-backup-directory`. It checks the integrity of each SQLite copy. Pause incoming collector samples and account changes for a backup that is consistent across all database files. Transfer backups to access-restricted encrypted storage outside the service disk. To restore, stop the service, move the current database files and associated WAL and SHM files to a safe location, restore the main database and its sibling `accounts` directory, then start the service and verify sign-in and tenant history. Treat backups and exports as sensitive.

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
- **Sensitive network data.** Collect only on authorized hosts. Local mode uses one account and loopback HTTP. Hosted mode uses HTTPS and allows up to 20 registered accounts. SQLite and exports contain sensitive telemetry and are readable by accounts with filesystem access. The app makes no firewall changes.

## Future improvements

Add verified email and password recovery, centralized PostgreSQL storage for multi-instance deployments, and Linux resolver adapters. See [the security audit](SECURITY_AUDIT.md) for deployment checks and known risks.
