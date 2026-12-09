"""Windows companion for the dashboard's Connect this computer button."""
import json
from pathlib import Path
from queue import Empty, SimpleQueue
import re
import sys
from threading import Event, Thread
from urllib.parse import parse_qs, urlsplit

import requests

if __package__:
    from .transport import send_sample
else:
    from transport import send_sample


def pairing_code(uri, trusted_origin):
    if len(uri) > 1024:
        raise ValueError("Invalid connection link.")
    link = urlsplit(uri)
    if link.scheme != "guardianpro" or link.netloc != "connect" or link.path not in ("", "/") or link.fragment:
        raise ValueError("Open a connection from the Network Guardian PRO dashboard.")
    fields = parse_qs(link.query, strict_parsing=True, max_num_fields=2)
    if set(fields) != {"origin", "code"} or fields["origin"] != [trusted_origin]:
        raise ValueError("This connector belongs to a different dashboard. Install it from the dashboard you use.")
    codes = fields["code"]
    if len(codes) != 1 or not re.fullmatch(r"[A-Za-z0-9_-]{43}", codes[0]):
        raise ValueError("Invalid connection link.")
    return codes[0]


def monitor(origin, code, stop, messages):
    with requests.Session() as client:
        try:
            response = client.post(origin + "/api/collector/pairing/redeem", json={"code": code},
                                   timeout=(5, 15), allow_redirects=False)
            if response.status_code != 200:
                messages.put("Connection request expired or could not be used. Close this window and try again from the website.")
                return
            token = response.json()["token"]
            if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
                raise ValueError("Invalid response.")
        except (requests.RequestException, ValueError, KeyError, TypeError):
            messages.put("Could not complete the connection. Close this window and try again from the website.")
            return
        while not stop.is_set():
            try:
                status, count = send_sample(client, origin, token)
                if status == 201:
                    messages.put(f"Monitoring is on. Last sample sent: {count} connections.")
                elif status in (401, 403):
                    messages.put("This computer was disconnected. Close this window and connect again from the website.")
                    return
                elif status == 429:
                    messages.put("Waiting for the next allowed sample.")
                else:
                    messages.put("The dashboard could not accept this sample. Retrying in about a minute.")
            except (requests.RequestException, OSError):
                messages.put("Could not send a sample. Retrying in about a minute.")
            stop.wait(65)


def pairing_account(origin, code):
    response = requests.post(origin + "/api/collector/pairing/inspect", json={"code": code},
                             timeout=(3, 5), allow_redirects=False)
    if response.status_code != 200:
        raise ValueError("This connection request expired. Return to the dashboard and connect again.")
    email = response.json()["email"]
    if not isinstance(email, str) or not email.isprintable() or len(email) > 254:
        raise ValueError("The dashboard returned an invalid account.")
    return email


def main():
    import tkinter as tk
    from tkinter import messagebox

    app = tk.Tk()
    app.withdraw()
    app.title("Network Guardian PRO")
    try:
        origin = json.loads(Path(__file__).with_name("service.json").read_text(encoding="utf-8"))["origin"]
        url = urlsplit(origin)
        if url.scheme != "https" or not url.hostname or url.netloc != url.hostname or url.path or url.query or url.fragment:
            raise ValueError("The installed dashboard address is invalid.")
        if len(sys.argv) != 2:
            raise ValueError("Click Connect this computer on the dashboard.")
        code = pairing_code(sys.argv[1], origin)
    except (OSError, ValueError, KeyError, TypeError) as error:
        messagebox.showerror("Network Guardian PRO", str(error), parent=app)
        app.destroy()
        return

    try:
        email = pairing_account(origin, code)
    except (requests.RequestException, ValueError, KeyError, TypeError):
        messagebox.showerror("Network Guardian PRO",
                             "Could not verify the connection request. Try connecting again from the dashboard.",
                             parent=app)
        app.destroy()
        return

    consent = messagebox.askyesno(
        "Connect this computer?",
        f"Send this computer’s network addresses, ports, process names and process IDs to {email} "
        f"on {url.hostname}?\n\n"
        "Only approve for computers you are allowed to monitor. Connecting replaces any previous connection "
        "for this account. Close the collector window at any time to stop.",
        parent=app, default="no",
    )
    if not consent:
        app.destroy()
        return

    app.deiconify()
    app.resizable(False, False)
    stop, messages = Event(), SimpleQueue()
    status = tk.StringVar(value="Connecting to your dashboard…")
    tk.Label(app, textvariable=status, wraplength=430, justify="left", padx=18, pady=14).pack()
    tk.Label(app, text=url.hostname, padx=18, pady=4).pack()

    def close():
        stop.set()
        app.destroy()

    def update():
        try:
            while True:
                status.set(messages.get_nowait())
        except Empty:
            pass
        app.after(300, update)

    tk.Button(app, text="Stop monitoring", command=close, padx=12, pady=4).pack(pady=12)
    app.protocol("WM_DELETE_WINDOW", close)
    Thread(target=monitor, args=(origin, code, stop, messages), daemon=True).start()
    app.after(300, update)
    app.mainloop()


if __name__ == "__main__":
    main()
