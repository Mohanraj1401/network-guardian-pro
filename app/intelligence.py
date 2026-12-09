import ipaddress
from threading import Lock

import requests
from sqlalchemy.dialects.sqlite import insert

from .models import Reputation, utc_now

URL = "https://api.abuseipdb.com/api/v2/check"


class Intelligence:
    def __init__(self, sessions, key):
        self.sessions = sessions
        self.key = key
        self.retry_at = 0
        self.lock = Lock()

    def lookup(self, value):
        if not isinstance(value, str) or "%" in value:
            raise ValueError("Provide a public IP address.")
        address = ipaddress.ip_address(value)
        if not address.is_global or address.is_multicast:
            raise ValueError("Provide a public unicast IP address.")
        ip = str(address)
        with self.lock:
            now = utc_now()
            with self.sessions() as db:
                cached = db.get(Reputation, ip)
                if cached and now - cached.checked < 86400:
                    return {"ip": ip, "status": "cached", "checked": cached.checked, **cached.details}
            if not self.key:
                return {"ip": ip, "status": "disabled"}
            if now < self.retry_at:
                return {"ip": ip, "status": "backoff", "retry_at": self.retry_at}
            try:
                response = requests.get(URL, headers={"Key": self.key, "Accept": "application/json"},
                                        params={"ipAddress": ip, "maxAgeInDays": 90},
                                        timeout=(2, 3), allow_redirects=False)
                if response.status_code == 429:
                    try:
                        delay = int(response.headers.get("Retry-After", "3600"))
                    except ValueError:
                        delay = 3600
                    self.retry_at = now + min(86400, max(60, delay))
                    return {"ip": ip, "status": "backoff", "retry_at": self.retry_at}
                if response.status_code != 200:
                    self.retry_at = now + 300
                    return {"ip": ip, "status": "unavailable"}
                data = response.json()["data"]
                score = int(data["abuseConfidenceScore"])
                reports = int(data["totalReports"])
                if not 0 <= score <= 100 or reports < 0:
                    raise ValueError("Invalid reputation response.")
                details = {"score": score, "reports": reports,
                           "last_reported": data.get("lastReportedAt"), "country": data.get("countryCode")}
            except (requests.RequestException, ValueError, TypeError, KeyError):
                self.retry_at = now + 60
                return {"ip": ip, "status": "unavailable"}
            with self.sessions.begin() as db:
                statement = insert(Reputation).values(ip=ip, checked=now, details=details)
                db.execute(statement.on_conflict_do_update(index_elements=[Reputation.ip],
                                                          set_={"checked": now, "details": details}))
            return {"ip": ip, "status": "fresh", "checked": now, **details}
