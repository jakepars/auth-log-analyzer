import re
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import database


class TestWebApp(unittest.TestCase):
    """Test administrator access through Flask's test browser."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary_directory = TemporaryDirectory()
        cls.original_database_path = database.DATABASE_PATH

        database.DATABASE_PATH = (
                Path(cls.temporary_directory.name) / "web_test.db"
        )

        from app import create_app

        cls.app = create_app()
        cls.app.config.update(
            TESTING=True,
            SECRET_KEY="automated-test-secret",
        )

    @classmethod
    def tearDownClass(cls) -> None:
        database.DATABASE_PATH = cls.original_database_path
        cls.temporary_directory.cleanup()

    def setUp(self) -> None:
        self.client = self.app.test_client()

        with database.open_database() as connection:
            connection.execute("DELETE FROM login_attempts")
            connection.execute("DELETE FROM alerts")
            connection.execute("DELETE FROM blocks")

    def get_admin_csrf_token(self) -> str:
        response = self.client.get("/admin")

        match = re.search(
            rb'name="csrf_token"\s+value="([^"]+)"',
            response.data,
        )

        self.assertIsNotNone(match)

        return match.group(1).decode("utf-8")

    def test_dashboard_requires_admin_login(self) -> None:
        response = self.client.get("/admin/dashboard")

        self.assertEqual(response.status_code, 302)
        self.assertIn("/admin", response.headers["Location"])

    def test_valid_admin_login_opens_dashboard(self) -> None:
        csrf_token = self.get_admin_csrf_token()

        response = self.client.post(
            "/admin",
            data={
                "csrf_token": csrf_token,
                "username": "soc_admin",
                "password": "AdminLab!2026",
            },
            follow_redirects=True,
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            b"Security Operations Dashboard",
            response.data,
        )

    def test_invalid_admin_login_is_rejected(self) -> None:
        csrf_token = self.get_admin_csrf_token()

        response = self.client.post(
            "/admin",
            data={
                "csrf_token": csrf_token,
                "username": "soc_admin",
                "password": "incorrect",
            },
            follow_redirects=True,
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            b"administrator credentials were incorrect",
            response.data,
        )

    def test_admin_login_requires_csrf_token(self) -> None:
        response = self.client.post(
            "/admin",
            data={
                "username": "soc_admin",
                "password": "AdminLab!2026",
            },
        )

        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()