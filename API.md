# Network Guardian PRO API

The application serves the API on the same origin as the dashboard. After registering in the browser, sign in using `GET /login` followed by `POST /login` with form fields `email`, `password` and the form's `csrf`. Keep the session cookie. For browser API writes, send the authenticated dashboard's `csrf-token` meta value as `X-CSRF-Token`. Use `Content-Type: application/json` for JSON bodies. Hosted data access is scoped to the signed-in account.

| Method | Path | Parameters or body |
| --- | --- | --- |
| GET | `/api/overview` | Monitor status, latest counters, recent activity and alerts |
| GET | `/api/status` | Collector status and last heartbeat |
| GET | `/healthz` | Public liveness and account database connectivity |
| GET | `/api/profile` | Account name, email, and collector token presence |
| GET | `/api/collector/windows` | Hosted mode. Download the Windows setup ZIP for the configured host. |
| POST | `/api/collector/pairing` | Hosted mode. Create a one-time pairing request for the signed-in account. |
| POST | `/api/collector/pairing/inspect` | Collector supplies `{"code":"..."}` to verify the destination account before consent. |
| POST | `/api/collector/pairing/redeem` | After consent, exchange the same one-time code for an upload credential. |
| POST | `/api/collector/token` | Developer API. Issue a credential and replace the previous one. |
| DELETE | `/api/collector/token` | Hosted mode. Revoke the active token. |
| POST | `/api/collector/sample` | Hosted mode. Bearer-token-only ingest. |
| GET | `/api/connections` | `q`, `pid`, `history=1`, `limit` |
| GET | `/api/processes` | `q`, `pid`, `history=1`, `limit` |
| GET | `/api/alerts` | `q`, `severity`, `status`, `limit` |
| GET | `/api/alerts/{id}` | Alert evidence and investigation history |
| PATCH | `/api/alerts/{id}` | `{"status":"investigated","note":"Reviewed the socket owner."}` |
| POST | `/api/reputation` | `{"ip":"8.8.8.8"}` |
| GET | `/api/dns` | `limit` and optional Windows collection status in the response |
| POST | `/api/dns/resolve` | `{"domain":"example.com"}` |
| POST | `/api/dns/observe` | `{"domain":"example.com"}`. Submit observations from an authorized DNS telemetry source. Each submitted event is counted. |
| GET | `/api/anomaly` | `limit` |
| GET | `/api/settings` | Current settings and reputation configuration presence |
| PATCH | `/api/settings` | Partial update, for example `{"interval":15,"suspicious_ports":[23,4444]}` |
| GET | `/api/reports/{period}.{format}` | Period `daily` or `weekly`, format `json`, `csv`, or `html`, and `kind=alerts` or `kind=connections` |

List endpoints return `{"items":[...]}`. The default limit is 100, or 30 for anomaly history. The allowed range is 1–1000. Timestamps use integer Unix seconds in UTC. DNS records include source provenance. Alert statuses are `open`, `investigated`, and `resolved`. Reputation status can be `fresh`, `cached`, `disabled`, `backoff`, or `unavailable`. Session start and login throttling apply per server process.

An unauthenticated API request receives 401. Invalid input returns 400 or 415, a missing or invalid CSRF token returns 403, and an unknown record returns 404. Errors are JSON objects with an `error` string. A successful report returns an attachment and the `X-Report-Truncated` header.

The collector sends a JSON object with a `connections` array and a Boolean `truncated` flag. The scoped credential goes in `Authorization: Bearer <collector-token>`. An accepted upload returns HTTP 201 with the number of accepted sockets. The collector token grants upload access only. A valid token may submit one sample per minute with up to 1,000 rows and a maximum request size of 512 KiB.

Pairing requests expire after three minutes, after browser logout, or when replaced by a newer request for the same account. Inspection does not consume the code or replace the existing collector. Redemption consumes the code and replaces the prior upload credential.
