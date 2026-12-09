from collections import Counter
from dataclasses import dataclass
import ipaddress
import math
from statistics import median

from .settings import LEVELS


@dataclass(frozen=True)
class Signal:
    rule: str
    score: int
    reason: str
    action: str

    def severity(self, settings):
        return LEVELS[sum(self.score >= bound for bound in settings["thresholds"])]


def ip_matches(value, networks):
    return bool(value) and any(ipaddress.ip_address(value.split("%")[0]) in network
                               for network in networks)


def detect(rows, settings, reputation, recent_attempts):
    allow = [ipaddress.ip_network(value) for value in settings["ip_allowlist"]]
    block = [ipaddress.ip_network(value) for value in settings["ip_blocklist"]]
    eligible = [row for row in rows if not ip_matches(row["remote_ip"], allow)]
    counts = Counter(row["pid"] for row in eligible if row["remote_ip"] and row["pid"] is not None)
    busy_pids = set()
    for row in eligible:
        ip, port = row["remote_ip"], row["remote_port"]
        pid = row["pid"]
        if ip_matches(ip, block):
            yield row, Signal("blocklist_match", 95, "Remote IP matches the configured blocklist.",
                              "Confirm the list entry and investigate the owning process.")
        if reputation.get(ip, 0) >= 75:
            yield row, Signal("ip_reputation", 75, f"AbuseIPDB reported confidence {reputation[ip]}/100.",
                              "Review reputation reports and validate the connection context.")
        if port in settings["suspicious_ports"]:
            yield row, Signal("watched_remote_port", 50, f"Remote port {port} is on the watch list.",
                              "Check the expected service and the owning process.")
        if row["state"] == "LISTEN" and row["local_port"] not in settings["expected_listeners"]:
            yield row, Signal("unexpected_listener", 30, "TCP listener port is outside the configured baseline.",
                              "Confirm that the service and its bind address are expected.")
        if row["direction"] == "outbound inferred" and port not in settings["expected_remote_ports"]:
            yield row, Signal("unusual_outbound_port", 35, "Inferred outbound socket uses an uncommon port for this baseline.",
                              "Verify the remote service and process activity.")
        if row["state"] == "SYN_SENT" and recent_attempts.get((pid, ip, port), 0) >= settings["attempts"]:
            yield row, Signal("repeated_syn_observations", 48, "Multiple distinct TCP endpoints were observed in SYN_SENT within five minutes.",
                              "Check for service reachability or unusual connection attempts.")
        if counts[pid] >= settings["frequency"] and pid not in busy_pids:
            busy_pids.add(pid)
            yield row, Signal("connection_volume", 55, f"PID {pid} has {counts[pid]} concurrent remote sockets.",
                              "Compare socket volume with the process baseline.")


def features(rows, new_count):
    peers = [row for row in rows if row["remote_ip"]]
    return [len(rows), new_count, len({row["remote_ip"] for row in peers}),
            sum(row["protocol"] == "UDP" for row in rows) / max(1, len(rows)),
            sum(row["direction"] == "outbound inferred" for row in rows),
            median([row["remote_port"] or 0 for row in peers]) if peers else 0]


FEATURES = ["socket count", "new sockets", "unique remote IPs", "UDP share",
            "inferred outbound sockets", "median remote port"]
MODEL = {"n_estimators": 64, "contamination": 0.05, "random_state": 42}


def anomaly_model(baseline, current, enabled):
    config = {"parameters": MODEL, "samples": len(baseline), "features": FEATURES,
              "minimum_samples": 40}
    clean = [row for row in baseline if len(row) == len(FEATURES)
             and all(isinstance(v, (int, float)) and math.isfinite(v) for v in row)]
    if not enabled or len(clean) < 40 or len(set(map(tuple, clean))) < 5:
        return config | {"status": "collecting baseline" if enabled else "disabled"}
    try:
        from sklearn.ensemble import IsolationForest
    except ImportError:
        return config | {"status": "dependency unavailable"}
    model = IsolationForest(**MODEL).fit(clean)
    score = float(model.decision_function([current])[0])
    departures = []
    for name, actual, history in zip(FEATURES, current, zip(*clean)):
        center = median(history)
        spread = median([abs(value - center) for value in history])
        departures.append((abs(actual - center) / max(1 if name != "UDP share" else 0.01, spread),
                           {"feature": name, "observed": actual, "baseline_median": center}))
    deviations = sorted(departures, key=lambda item: item[0], reverse=True)
    return config | {"status": "anomaly" if score < 0 else "within baseline",
                     "decision_score": round(score, 6),
                     "largest_deviations": [item for _, item in deviations[:3]]}


def dns_signals(name, count, allowlist):
    if any(name == domain or name.endswith("." + domain) for domain in allowlist):
        return
    if max(map(len, name.split("."))) >= 48:
        yield Signal("dns_long_label", 35, "DNS name contains a label of at least 48 characters.",
                     "Check the name against expected application telemetry.")
    if count >= 5:
        yield Signal("dns_repetition", 35, f"{count} DNS events for this name within one minute.",
                     "Compare the frequency and telemetry source with normal resolver behavior.")
