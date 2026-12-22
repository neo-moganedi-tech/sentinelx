import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from src.database import save_event, event_exists


QUERY = (
    "*[System[(EventID=4624 or EventID=4625)]]"
)


def collect_windows_events(limit=200):

    command = [
        "wevtutil",
        "qe",
        "Security",
        "/q:" + QUERY,
        "/f:xml",
        "/c:" + str(limit),
        "/rd:true"
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=True
        )

    except subprocess.CalledProcessError as error:
        raise RuntimeError(
            error.stderr.strip()
            or "Unable to read Windows Security logs."
        )

    except FileNotFoundError:
        raise RuntimeError(
            "wevtutil was not found on this Windows system."
        )

    except subprocess.TimeoutExpired:
        raise RuntimeError(
            "Windows log collection timed out."
        )

    xml_data = "<Events>" + result.stdout + "</Events>"

    root = ET.fromstring(xml_data)

    namespace = {"e": "http://schemas.microsoft.com/"
                        "win/2004/08/events/event"}

    collected = 0

    for record in root.findall("e:Event", namespace):

        system = record.find("e:System", namespace)

        if system is None:
            continue

        event_id_node = system.find("e:EventID", namespace)

        if event_id_node is None:
            continue

        event_id = int(event_id_node.text)

        time_node = system.find(
            "e:TimeCreated", namespace
        )

        if time_node is None:
            continue

        event_time = time_node.attrib.get("SystemTime")

        if not event_time:
            continue

        computer_node = system.find(
            "e:Computer", namespace
        )

        computer = (
            computer_node.text
            if computer_node is not None
            else "Unknown"
        )

        event_data = record.find(
            "e:EventData", namespace
        )

        fields = {}

        if event_data is not None:
            for item in event_data.findall("e:Data", namespace):
                name = item.attrib.get("Name")

                if name:
                    fields[name] = item.text or ""

        if event_id == 4625:
            username = fields.get(
                "TargetUserName", "Unknown"
            )
        else:
            username = fields.get(
                "TargetUserName",
                fields.get("SubjectUserName", "Unknown")
            )

        ip_address = fields.get(
            "IpAddress", "Unknown"
        )

        if not username or username == "-":
            username = "Unknown"

        if not ip_address or ip_address == "-":
            ip_address = "Unknown"

        event = {
            "event_id": event_id,
            "username": username,
            "ip_address": ip_address,
            "computer": computer,
            "event_time": event_time,
            "source": "Windows Security Log"
        }

        if not event_exists(event):
            save_event(event)
            collected += 1

    return collected