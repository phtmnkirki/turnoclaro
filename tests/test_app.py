import os
import tempfile
import unittest

os.environ["SECRET_KEY"] = "test-secret-key"
fd, path = tempfile.mkstemp()
os.close(fd)
os.environ["DATABASE_PATH"] = path

from app import app, init_db


class TurnoClaroTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.config["TESTING"] = True
        init_db()

    def setUp(self):
        self.client = app.test_client()

    def csrf(self, response):
        with self.client.session_transaction() as session:
            return session["csrf_token"]

    def test_public_and_protected_routes(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_login_and_session(self):
        page = self.client.get("/login")
        token = self.csrf(page)
        result = self.client.post("/login", data={"csrf_token": token, "email": "demo@turnoclaro.local", "password": "TurnoClaro#2026"})
        self.assertEqual(result.status_code, 302)
        self.assertEqual(self.client.get("/dashboard").status_code, 200)

    def test_csrf_is_required(self):
        self.assertEqual(self.client.post("/login", data={"email": "x", "password": "x"}).status_code, 400)


if __name__ == "__main__":
    unittest.main()
