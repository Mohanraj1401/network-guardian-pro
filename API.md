# Network Guardian PRO API

The application serves the API on the same loopback origin as the dashboard. After registering the local account in the browser, sign in using `GET /login` followed by `POST /login` with form fields `email`, `password` and the form's `csrf`. Keep the session cookie. For each API write, use `Content-Type: application/json` and send the authenticated dashboard's `csrf-token` meta value as `X-CSRF-Token`. The login token is rotated at login.

| Method | Path | Parameters or body |
| --- | --- | --- |
| GET | `/api/overview` | Monitor status, latest counters, recent activity and alerts |
| GET | `/api/status` | Collector status and last heartbeat |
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
