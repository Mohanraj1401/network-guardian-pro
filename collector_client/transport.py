"""Send a bounded socket sample to a paired dashboard."""
if __package__:
    from app.socket_snapshot import DIRECTIONS, MAX_SOCKETS, STATES, collect
else:
    from socket_snapshot import DIRECTIONS, MAX_SOCKETS, STATES, collect


def send_sample(client, origin, token):
    sockets, _ = collect()
    for row in sockets[:MAX_SOCKETS]:
        if row["state"] not in STATES:
            row["state"] = "NONE"
        if row["direction"] not in DIRECTIONS:
            row["direction"] = "unknown"
        for key in ("local_ip", "remote_ip"):
            if row[key]:
                row[key] = row[key].split("%")[0]
        if row["process"]:
            row["process"] = "".join(letter for letter in row["process"] if letter.isprintable())[:128] or None
    response = client.post(origin + "/api/collector/sample",
                           headers={"Authorization": "Bearer " + token},
                           json={"connections": sockets[:MAX_SOCKETS], "truncated": len(sockets) > MAX_SOCKETS},
                           timeout=(5, 30), allow_redirects=False)
    return response.status_code, min(len(sockets), MAX_SOCKETS)
