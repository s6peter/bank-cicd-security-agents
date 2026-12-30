"""Verify runtime config and CSRF behavior without a live database."""
import os
import secrets
import unittest
from unittest.mock import MagicMock, patch

os.environ.setdefault("DATABASE_URL", "postgresql://db/voting")
os.environ.setdefault("FLASK_SECRET_KEY", secrets.token_hex(32))
os.environ.setdefault("SESSION_COOKIE_SECURE", "false")

from app import app


class TestSecurity(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()
        self.db_init = patch("app.init_db")
        self.db_init.start()
        self.addCleanup(self.db_init.stop)

    def test_no_permissive_cors(self):
        response = self.client.get("/options", headers={"Origin": "https://untrusted.example"})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("Access-Control-Allow-Origin", response.headers)

    def test_vote_requires_csrf_token(self):
        with patch("app.connection") as connect:
            response = self.client.post("/votes", json={"season": "summer"})
            self.assertEqual(response.status_code, 400)
            connect.assert_not_called()

    def test_valid_session_token_records_vote(self):
        options = self.client.get("/options")
        self.assertEqual(options.headers["Cache-Control"], "no-store")
        token = options.json["csrf_token"]
        with patch("app.connection") as connect:
            connection = MagicMock()
            connect.return_value.__enter__.return_value = connection
            result = self.client.post("/votes", json={"season": "summer"},
                                      headers={"X-CSRFToken": token})
            self.assertEqual(result.status_code, 201)
            connection.execute.assert_called_once()

    def test_token_from_another_session_is_rejected(self):
        token = self.client.get("/options").json["csrf_token"]
        with patch("app.connection") as connect:
            result = app.test_client().post("/votes", json={"season": "summer"},
                                            headers={"X-CSRFToken": token})
            self.assertEqual(result.status_code, 400)
            connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
