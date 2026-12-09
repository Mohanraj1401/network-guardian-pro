"""Read completed DNS queries from the optional Windows DNS Client event log."""
from datetime import datetime
import os
from pathlib import Path
# Windows event-log reader with a fixed executable and arguments.
import subprocess  # nosec B404
import sys

from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException

from .settings import domain_name

CHANNEL = "Microsoft-Windows-DNS-Client/Operational"
SOURCE = "observed Windows DNS client"
NAMESPACE = {"ev": "http://schemas.microsoft.com/win/2004/08/events/event"}
QUERY = "*[System[(EventID=3008) and TimeCreated[timediff(@SystemTime) <= 900000]]]"


def parse_events(xml):
    if not xml.strip():
        return []
    events = []
    for event in ElementTree.fromstring(xml).findall("ev:Event", NAMESPACE):
        system = event.find("ev:System", NAMESPACE)
        if system is None:
            continue
        values = {field.get("Name"): field.text or "" for field in
                  event.findall("ev:EventData/ev:Data", NAMESPACE)}
        created = system.find("ev:TimeCreated", NAMESPACE)
        record = system.findtext("ev:EventRecordID", namespaces=NAMESPACE)
        if created is None or not record:
            continue
        try:
            timestamp = int(datetime.fromisoformat(created.get("SystemTime", "")).timestamp())
            name = domain_name(values.get("QueryName"), allow_single=True)
        except (ValueError, OverflowError, OSError):
            continue
        events.append({"timestamp": timestamp, "source": SOURCE, "subject": name,
                       "reference": f"{created.get('SystemTime')}:{record}",
                       "details": {"result": values.get("QueryStatus"), "type": values.get("QueryType"),
                                   "answers": values.get("QueryResults", "")[:2048]}})
    return events


def collect_dns(enabled):
    if not enabled:
        return "disabled", []
    if sys.platform != "win32":
        return "unsupported on this OS", []
    executable = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "wevtutil.exe"
    try:
        # The program and all arguments are fixed by the local deployment.
        result = subprocess.run([str(executable), "qe", CHANNEL, f"/q:{QUERY}", "/rd:true",  # nosec B603
                                 "/c:250", "/f:xml", "/e:Events", "/uni:true"],
                                capture_output=True, check=True, timeout=3,
                                creationflags=subprocess.CREATE_NO_WINDOW)
        raw = result.stdout
        if raw.startswith(b"\xff\xfe"):
            xml = raw.decode("utf-16")
        elif b"\x00" in raw[:16]:
            xml = raw.decode("utf-16-le")
        else:
            xml = raw.decode("utf-8-sig")
        return "available", parse_events(xml)
    except (OSError, subprocess.SubprocessError, UnicodeError, ElementTree.ParseError, DefusedXmlException):
        return "unavailable (check event log access)", []
