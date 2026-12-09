import socket

import psutil


MAX_SOCKETS = 1000
STATES = {"ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2", "TIME_WAIT",
          "CLOSE", "CLOSE_WAIT", "LAST_ACK", "LISTEN", "CLOSING", "NONE", "DELETE_TCB",
          "IDLE", "BOUND"}
DIRECTIONS = {"unknown", "inbound inferred", "outbound inferred"}


def collect():
    sockets = psutil.net_connections(kind="inet")
    listeners = {(s.laddr.ip, s.laddr.port) for s in sockets if s.status == psutil.CONN_LISTEN}
    processes = {}
    rows = []
    for conn in sockets:
        if not conn.laddr:
            continue
        pid = conn.pid
        if pid is not None and pid not in processes:
            details = {"pid": pid, "name": None, "executable": None, "status": None,
                       "started": None, "connections": 0}
            try:
                process = psutil.Process(pid)
                details.update(process.as_dict(attrs=["name", "status"], ad_value=None))
                details["started"] = process.create_time()
                details["executable"] = process.exe()
            except (psutil.Error, OSError):
                pass
            processes[pid] = details
        if pid in processes:
            processes[pid]["connections"] += 1
        ip, port = conn.laddr
        remote_ip, remote_port = conn.raddr if conn.raddr else (None, None)
        protocol = "TCP" if conn.type == socket.SOCK_STREAM else "UDP"
        direction = "unknown"
        if protocol == "TCP" and remote_ip:
            # Match an observed wildcard listener.
            wildcard = "::" if ":" in ip else "0.0.0.0"  # nosec B104
            if (ip, port) in listeners or (wildcard, port) in listeners:
                direction = "inbound inferred"
            elif conn.status == "SYN_SENT" or port >= 49152 > remote_port:
                direction = "outbound inferred"
        process = processes.get(pid, {})
        rows.append({"local_ip": ip, "local_port": port, "remote_ip": remote_ip,
                     "remote_port": remote_port, "state": conn.status, "protocol": protocol,
                     "pid": pid, "process": process.get("name"), "process_started": process.get("started"),
                     "direction": direction})
    return rows, processes
