import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import database
from auth_service import attempt_login
from security_service import get_active_block


class TestSecurityWorkflow(unittest.TestCase):
    """Test authentication, detection, and blocking together."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary_directory = TemporaryDirectory()
        cls.original_database_path = database.DATABASE_PATH

        database.DATABASE_PATH = (
                Path(cls.temporary_directory.name) / "security_test.db"
        )

        database.initialize_database()

    @classmethod
    def tearDownClass(cls) -> None:
        database.DATABASE_PATH = cls.original_database_path
        cls.temporary_directory.cleanup()

    def setUp(self) -> None:
        """Clear activity before every test while preserving users."""

        with database.open_database() as connection:
            connection.execute("DELETE FROM login_attempts")
            connection.execute("DELETE FROM alerts")
            connection.execute("DELETE FROM blocks")

    def test_successful_login_is_recorded(self) -> None:
        result = attempt_login(
            username="alex",
            password="BlueSky!27",
            source_ip="203.0.113.101",
        )

        self.assertEqual(result["status"], "success")

        with database.open_database() as connection:
            row = connection.execute(
                """
                SELECT username, source_ip, result
                FROM login_attempts
                """
            ).fetchone()

        self.assertEqual(row["username"], "alex")
        self.assertEqual(row["source_ip"], "203.0.113.101")
        self.assertEqual(row["result"], "SUCCESS")

    def test_invalid_ip_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            attempt_login(
                username="alex",
                password="BlueSky!27",
                source_ip="999.999.999.999",
            )

    def test_brute_force_creates_block_and_alert(self) -> None:
        source_ip = "203.0.113.102"

        for _attempt in range(5):
            result = attempt_login(
                username="alex",
                password="incorrect",
                source_ip=source_ip,
            )

        self.assertEqual(
            result["title"],
            "Source temporarily blocked",
        )

        block = get_active_block(source_ip)

        self.assertIsNotNone(block)
        self.assertEqual(
            block["reason"],
            "Brute-force activity detected",
        )

        blocked_result = attempt_login(
            username="alex",
            password="BlueSky!27",
            source_ip=source_ip,
        )

        self.assertEqual(
            blocked_result["title"],
            "Source temporarily blocked",
        )

        with database.open_database() as connection:
            alert = connection.execute(
                """
                SELECT alert_type, severity
                FROM alerts
                """
            ).fetchone()

        self.assertEqual(alert["alert_type"], "BRUTE_FORCE")
        self.assertEqual(alert["severity"], "HIGH")

    def test_password_spray_creates_block_and_alert(self) -> None:
        source_ip = "192.0.2.102"
        usernames = [
            "alex",
            "sam",
            "jordan",
            "taylor",
            "morgan",
        ]

        for username in usernames:
            result = attempt_login(
                username=username,
                password="incorrect",
                source_ip=source_ip,
            )

        self.assertEqual(
            result["title"],
            "Source temporarily blocked",
        )

        block = get_active_block(source_ip)

        self.assertIsNotNone(block)
        self.assertEqual(
            block["reason"],
            "Password-spraying activity detected",
        )

        with database.open_database() as connection:
            alert = connection.execute(
                """
                SELECT alert_type, severity
                FROM alerts
                """
            ).fetchone()

        self.assertEqual(alert["alert_type"], "PASSWORD_SPRAY")
        self.assertEqual(alert["severity"], "CRITICAL")


if __name__ == "__main__":
    unittest.main()