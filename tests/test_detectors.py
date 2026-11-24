import unittest
from datetime import datetime, timedelta

from detectors import detect_brute_force, detect_password_spraying


class TestDetectors(unittest.TestCase):
    """Tests for authentication attack detection rules."""

    def create_record(
            self,
            timestamp: datetime,
            username: str,
            ip_address: str,
            result: str = "FAIL",
    ) -> dict:
        return {
            "timestamp": timestamp,
            "username": username,
            "ip_address": ip_address,
            "result": result,
        }

    def test_brute_force_is_detected(self) -> None:
        start_time = datetime(2026, 11, 23, 9, 0)

        records = [
            self.create_record(
                timestamp=start_time + timedelta(minutes=minute),
                username="alex",
                ip_address="203.0.113.50",
            )
            for minute in range(5)
        ]

        alerts = detect_brute_force(records)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["alert_type"], "BRUTE_FORCE")
        self.assertEqual(alerts[0]["username"], "alex")
        self.assertEqual(alerts[0]["failed_attempts"], 5)

    def test_four_failures_do_not_trigger_brute_force(self) -> None:
        start_time = datetime(2026, 11, 23, 9, 0)

        records = [
            self.create_record(
                timestamp=start_time + timedelta(minutes=minute),
                username="alex",
                ip_address="203.0.113.50",
            )
            for minute in range(4)
        ]

        alerts = detect_brute_force(records)

        self.assertEqual(alerts, [])

    def test_password_spraying_is_detected(self) -> None:
        start_time = datetime(2026, 11, 23, 10, 0)
        usernames = ["jordan", "taylor", "morgan", "casey", "riley"]

        records = [
            self.create_record(
                timestamp=start_time + timedelta(minutes=index),
                username=username,
                ip_address="192.0.2.25",
            )
            for index, username in enumerate(usernames)
        ]

        alerts = detect_password_spraying(records)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["alert_type"], "PASSWORD_SPRAY")
        self.assertEqual(
            len(alerts[0]["targeted_usernames"]),
            5,
        )

    def test_repeated_username_is_not_password_spraying(self) -> None:
        start_time = datetime(2026, 11, 23, 10, 0)

        records = [
            self.create_record(
                timestamp=start_time + timedelta(minutes=minute),
                username="alex",
                ip_address="192.0.2.25",
            )
            for minute in range(5)
        ]

        alerts = detect_password_spraying(records)

        self.assertEqual(alerts, [])


if __name__ == "__main__":
    unittest.main()