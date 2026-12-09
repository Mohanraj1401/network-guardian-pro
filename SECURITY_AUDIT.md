# Security review

This review covers the local Windows app, the hosted Flask routes and the supplied single-instance Render deployment. The test databases and accounts were temporary. No external target was tested.

## Findings and changes

| Finding | Change |
| --- | --- |
| The original account model had one identity and one telemetry store. | Hosted account authentication is separate from per-account telemetry databases. The server resolves the database from the authenticated account or a scoped collector token. |
| The original signed session cookie could remain usable after logout if copied. | Session identifiers are random, their digests and expiration are stored server-side, and logout revokes the identifier. Sign-in replaces the prior CSRF value. |
| A host rejected by Flask could cause the authentication redirect to fail. | Untrusted hosts receive a generic HTTP 400 before authentication redirects run. |
| The Windows event-log reader used the standard XML parser. | The reader uses defusedxml. The subprocess takes a fixed system executable and fixed arguments, with a timeout and no shell. |
| Hosting the original monitor would expose hosting-environment telemetry to users. | Gunicorn starts only the web service. An authenticated collector sends telemetry from the user's authorized computer. |
| Public account creation and telemetry writes could consume significant resources. | Hosted registration is capped at 20 accounts. Registration, login, expensive browser routes, and collector traffic are rate-limited. Payload sizes, Argon2 concurrency, and retained record counts are bounded. |

## Controls

- Argon2id hashes passwords. Existing local scrypt hashes migrate on successful login. Email addresses are normalized and unique. Login errors use the same message for invalid credentials.
- Hosted session cookies use `Secure`, `HttpOnly`, `SameSite=Strict`, and an eight-hour expiration. State-changing browser routes require CSRF protection. Collector uploads require a revocable bearer token whose SHA-256 digest is stored server-side.
- The Windows collector pairs through a one-use, three-minute request bound to the active browser session. It checks the destination site's HTTPS identity and displays the verified account before the user consents to send observations. A pending pairing request leaves the existing collector credential valid.
- Hosted responses use HSTS, CSP, frame protection, referrer restrictions and MIME sniffing protection. Flask trusts only the configured hostnames. Render terminates public TLS.
- Inputs are validated server-side. Duplicate form, query and JSON fields are rejected. Multipart uploads are disabled. ORM queries use parameters, search wildcards are escaped, and UI data uses template escaping and DOM text nodes. CSV exports escape spreadsheet formula prefixes.
- Hosted DNS and reputation requests use fixed HTTPS destinations without redirects. Queries do not connect to user-provided hosts or returned IP addresses. Collector input is stored as observations, and it cannot run commands on the server.
- Web and database errors avoid exposing request contents and exception details. Passwords and collector tokens are never stored in plaintext. Accounts and telemetry are kept outside the public asset directory.
- A SQLite backup script checks each copy with `PRAGMA quick_check`. Recovery instructions and environment settings are in the README.

## Checks performed

- `python -m pytest -q` on Windows passed 15 tests. Coverage includes registration, duplicate emails, Argon2id storage, legacy migration, invalid credentials, API authentication, tenant isolation, token revocation, login throttling, session expiry, logout, HTML escaping, duplicate parameters, CSRF, upload rejection, protected artifacts, safe search input, request limits, and response security headers.
- `python -m bandit -q -r app scripts run.py wsgi.py` passed after review. The two narrow suppressions for the Windows event-log subprocess cover a fixed executable and arguments. The wildcard socket address in the monitor is a comparison against observed data.
- `python -m pip_audit --local --strict --progress-spinner off` reported no known vulnerabilities for the installed verification environment at audit time. This covers Python packages known to the advisory service. The repository workflow repeats it on Linux.
- `python -m pip check` found no broken requirements. `node --check app/static/guardian.js` passed.
- The same pytest suite passed on Ubuntu. A separate Gunicorn HTTPS smoke test registered and signed in a temporary account, called the health endpoint, and uploaded 11 real local sockets with the collector.
- A backup of the local database passed SQLite integrity verification before the updated Windows server resumed serving on port 8081.
- No external penetration test or OWASP ZAP run was performed. Public Render deployment and edge verification require account authorization.

## Remaining risks

- This configuration is sized for a supervised pilot. Rate limits are per worker and reset on restart. Retain one Gunicorn worker and one Render instance. An internet-facing service still needs abuse monitoring, backup monitoring, and capacity testing.
- Email ownership verification, password recovery, MFA, and administrator-managed account recovery are pending. Public registration can exhaust the account limit.
- A valid collector controls the telemetry it submits for its own account. Its token can be revoked in **My account**. Closely timed requests already accepted can finish after revocation.
- SQLite backups, exports, process names, IP addresses, and analyst notes are sensitive. Protect them with operational permissions and encrypted off-host storage. Hosted mode supports small, bounded retention on one persistent disk.
- Dependencies, vendored JavaScript, OS packages, and Render infrastructure require ongoing advisory review. The audit is a point-in-time check.

## Render deployment checks

1. Grant the Render GitHub integration access to the private repository and verify the Free plan.
2. Set the hosted secret and SQLite path through Render. Free instance storage is temporary and should only hold demonstration data.
3. Verify HTTP redirects to HTTPS, the certificate matches the hostname, `/healthz` returns 200, and the secure session cookie and HSTS appear through Render’s edge.
4. Register two independent test accounts, upload an authorized sample to one, and confirm that its connection and report data are absent in the other.
5. Back up the database and exercise a restore in a separate environment before accepting operational data.
