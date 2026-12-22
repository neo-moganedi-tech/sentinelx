import unittest
from datetime import datetime, timedelta, timezone

from src.detector import detect_brute_force


class TestSentinelXDetector(unittest.TestCase):

    def setUp(self):
        self.now = datetime.now(timezone.utc)

    def create_event(self, username, ip, minutes_ago):
        return {
            "event_id": 4625,
            "username": username,
            "ip_address": ip,
            "event_time": (
                self.now - timedelta(minutes=minutes_ago)
            ).isoformat()
        }

    def test_detects_brute_force(self):
        events = [
            self.create_event("admin", "192.168.1.10", 1),
            self.create_event("admin", "192.168.1.10", 2),
            self.create_event("admin", "192.168.1.10", 3),
            self.create_event("admin", "192.168.1.10", 4),
            self.create_event("admin", "192.168.1.10", 5)
        ]

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

    def test_does_not_alert_below_threshold(self):
        events = [
            self.create_event("admin", "192.168.1.10", 1),
            self.create_event("admin", "192.168.1.10", 2)
        ]

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 0)

    def test_ignores_old_events(self):
        events = [
            self.create_event("admin", "192.168.1.10", 20),
            self.create_event("admin", "192.168.1.10", 21),
            self.create_event("admin", "192.168.1.10", 22),
            self.create_event("admin", "192.168.1.10", 23),
            self.create_event("admin", "192.168.1.10", 24)
        ]

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 0)


if __name__ == "__main__":
    unittest.main()
