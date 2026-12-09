import ipaddress
import re

LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
DEFAULTS = {
    "interval": 10,
    "suspicious_ports": [23, 4444],
    "expected_listeners": [135, 445],
    "expected_remote_ports": [53, 80, 123, 443, 853, 993],
    "ip_allowlist": [],
    "ip_blocklist": [],
    "domain_allowlist": [],
    "frequency": 20,
    "attempts": 3,
    "thresholds": [40, 65, 85],
    "minimum_severity": "LOW",
    "retention_days": 7,
    "ml_enabled": True,
    "windows_dns": False,
    "auto_reputation": False,
}


def domain_name(value, allow_single=False):
    if not isinstance(value, str):
        raise ValueError("Provide a DNS name.")
    try:
        name = value.strip().rstrip(".").encode("idna").decode().lower()
    except UnicodeError as exc:
        raise ValueError("Invalid DNS name.") from exc
    if len(name) > 253 or ("." not in name and not allow_single) or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in name.split(".")
    ):
        raise ValueError("Invalid DNS name.")
    return name


def validate_settings(payload, previous):
    if not isinstance(payload, dict) or payload.keys() - DEFAULTS.keys():
        raise ValueError("Unknown settings or invalid object.")
    data = previous | payload
    for key, bounds in {
        "interval": (2, 300), "frequency": (3, 1000), "attempts": (2, 100),
        "retention_days": (1, 90),
    }.items():
        low, high = bounds
        if type(data[key]) is not int or not low <= data[key] <= high:
            raise ValueError(f"{key} must be an integer between {low} and {high}.")
    for key in ("ml_enabled", "auto_reputation", "windows_dns"):
        if type(data[key]) is not bool:
            raise ValueError(f"{key} must be true or false.")
    if data["minimum_severity"] not in LEVELS:
        raise ValueError("Invalid minimum severity.")
    for key in ("thresholds", "suspicious_ports", "expected_listeners", "expected_remote_ports",
                "ip_allowlist", "ip_blocklist", "domain_allowlist"):
        values = data[key]
        if not isinstance(values, list) or len(values) > 256:
            raise ValueError(f"{key} must be a list of at most 256 values.")
        if key.startswith("ip_"):
            if not all(isinstance(v, str) for v in values):
                raise ValueError(f"{key} accepts IP addresses and CIDR ranges.")
            data[key] = [str(ipaddress.ip_network(v, strict=False)) for v in values]
        elif key == "domain_allowlist":
            data[key] = [domain_name(v, allow_single=True) for v in values]
        elif key == "thresholds":
            if (len(values) != 3 or any(type(v) is not int or not 1 <= v <= 100 for v in values)
                    or values != sorted(set(values))):
                raise ValueError("Provide three strictly ascending risk thresholds between 1 and 100.")
        elif any(type(v) is not int or not 1 <= v <= 65535 for v in values):
            raise ValueError(f"{key} accepts integer ports between 1 and 65535.")
    return data
