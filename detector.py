from datetime import datetime, timedelta, timezone


FAILED_LOGIN_EVENT = 4625
SUCCESSFUL_LOGIN_EVENT = 4624

THRESHOLD = 5
TIME_WINDOW_MINUTES = 10


def detect_brute_force(events):
    failed_events = []

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(minutes=TIME_WINDOW_MINUTES)

    for event in events:
        if event["event_id"] != FAILED_LOGIN_EVENT:
            continue

        try:
            event_time = datetime.fromisoformat(
                event["event_time"].replace("Z", "+00:00")
            )

            if event_time.tzinfo is None:
                event_time = event_time.replace(tzinfo=timezone.utc)

        except (ValueError, AttributeError):
            continue

        if cutoff <= event_time <= now:
            failed_events.append(event)

    groups = {}

    for event in failed_events:
        key = (
            event["username"],
            event["ip_address"]
        )

        groups.setdefault(key, []).append(event)

    alerts = []

    for (username, ip_address), matching_events in groups.items():

        attempts = len(matching_events)

        if attempts >= THRESHOLD:

            alerts.append({
                "username": username,
                "ip_address": ip_address,
                "attempts": attempts,
                "severity": "HIGH",
                "description": (
                    f"Possible brute-force activity: "
                    f"{attempts} failed login attempts "
                    f"within {TIME_WINDOW_MINUTES} minutes."
                ),
                "alert_time": datetime.now(
                    timezone.utc
                ).isoformat()
            })

    return alerts