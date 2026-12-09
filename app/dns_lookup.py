"""Resolve hosted requests through a fixed public DNS API."""
import ipaddress

import requests

RESOLVER = "https://cloudflare-dns.com/dns-query"


def public_lookup(name):
    addresses = set()
    for record_type in ("A", "AAAA"):
        try:
            response = requests.get(RESOLVER, params={"name": name + ".", "type": record_type},
                                    headers={"Accept": "application/dns-json"}, allow_redirects=False,
                                    timeout=(2, 3))
            if response.status_code != 200:
                continue
            data = response.json()
            for record in data.get("Answer", []):
                if record.get("type") not in {1, 28}:
                    continue
                ip = ipaddress.ip_address(record["data"])
                if ip.is_global and not ip.is_multicast:
                    addresses.add(str(ip))
        except (requests.RequestException, AttributeError, ValueError, TypeError, KeyError):
            continue
    return sorted(addresses)
