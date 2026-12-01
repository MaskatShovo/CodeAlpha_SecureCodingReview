"""Security regression checks using only temporary data and in-process requests."""
from contextlib import closing
from pathlib import Path
import re
import secrets
import sqlite3
import tempfile
import unittest

from remediated.access_app import create_app as access_app
from remediated.sql_app import create_app as sql_app
from remediated.security import add_user, init_database


class SecurityRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.database = Path(cls.directory.name) / "users.db"
        cls.password = secrets.token_urlsafe(20)
        init_database(cls.database)
        add_user(cls.database, "admin", cls.password, True)
        add_user(cls.database, "jack", cls.password)
        add_user(cls.database, "<script>alert(1)</script>", cls.password)
        cls.config = {"TESTING": True, "SECRET_KEY": secrets.token_hex(32), "DATABASE": str(cls.database)}
        cls.sql = sql_app(cls.config)
        cls.access = access_app(cls.config)

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def setUp(self):
        self.client = self.access.test_client()
        self.sql_client = self.sql.test_client()

    def token(self, client, path="/"):
        response = client.get(path, base_url="https://localhost")
        self.assertEqual(response.status_code, 200)
        return re.search(rb'name="csrf_token" value="([^"]+)"', response.data)[1].decode()

    def post(self, client, endpoint, username, password):
        token = self.token(client)
        return client.post(endpoint, data={"username": username, "password": password, "csrf_token": token}, base_url="https://localhost")

    def login(self, username="jack"):
        response = self.post(self.client, "/lab/login", username, self.password)
        self.assertEqual(response.status_code, 303)

    def test_sql_correct_password_still_works(self):
        r = self.post(self.sql_client, "/lab", "admin", self.password)
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"Login successful", r.data)

    def test_sql_wrong_password_rejected(self):
        self.assertEqual(self.post(self.sql_client, "/lab", "admin", "wrong").status_code, 401)

    def test_sql_injection_variants_rejected(self):
        for value in ("admin' -- ", "' OR 1=1 -- ", "' UNION SELECT 1,2,3 --", "'"):
            with self.subTest(value=value):
                r = self.post(self.sql_client, "/lab", value, "wrong")
                self.assertEqual(r.status_code, 401)
                self.assertNotIn(b"Login successful", r.data)

    def test_sql_failure_does_not_echo_query_or_password(self):
        marker = secrets.token_urlsafe(14)
        r = self.post(self.sql_client, "/lab", "'", marker)
        for forbidden in (b"SELECT", b"syntax error", marker.encode(), b"database.db"):
            self.assertNotIn(forbidden, r.data)

    def test_sql_database_failure_is_generic(self):
        with tempfile.TemporaryDirectory() as directory:
            app = sql_app({**self.config, "DATABASE": str(Path(directory) / "missing.db")})
            r = self.post(app.test_client(), "/lab", "admin", self.password)
            self.assertEqual(r.status_code, 503)
            self.assertNotIn(b"no such table", r.data)
            self.assertIn(b"Service temporarily unavailable", r.data)

    def test_forged_legacy_admin_cookie_rejected(self):
        self.client.set_cookie("admin", "1", domain="localhost")
        self.assertEqual(self.client.get("/lab/login", base_url="https://localhost").status_code, 401)
        self.assertEqual(self.client.get("/admin", base_url="https://localhost").status_code, 401)

    def test_regular_user_cannot_become_admin_with_cookie(self):
        self.login()
        self.client.set_cookie("admin", "1", domain="localhost")
        self.assertEqual(self.client.get("/admin", base_url="https://localhost").status_code, 403)
        r = self.client.get("/lab/login", base_url="https://localhost")
        self.assertEqual(r.status_code, 200)
        self.assertNotIn(b"Admin access granted", r.data)

    def test_admin_authentication_and_authorization_work(self):
        self.login("admin")
        r = self.client.get("/admin", base_url="https://localhost")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"Admin access granted", r.data)

    def test_tampered_signed_session_rejected(self):
        self.login("admin")
        cookie = self.client.get_cookie("session", domain="localhost")
        payload, stamp, signature = cookie.value.rsplit(".", 2)
        signature = ("A" if signature[0] != "A" else "B") + signature[1:]
        self.client.set_cookie("session", ".".join((payload, stamp, signature)), domain="localhost")
        self.assertEqual(self.client.get("/admin", base_url="https://localhost").status_code, 401)

    def test_role_revocation_applies_to_existing_session(self):
        self.login("admin")
        try:
            with closing(sqlite3.connect(self.database)) as db, db:
                db.execute("UPDATE users SET is_admin = 0 WHERE username = ?", ("admin",))
            self.assertEqual(self.client.get("/admin", base_url="https://localhost").status_code, 403)
        finally:
            with closing(sqlite3.connect(self.database)) as db, db:
                db.execute("UPDATE users SET is_admin = 1 WHERE username = ?", ("admin",))

    def test_wrong_login_clears_previous_identity(self):
        self.login("admin")
        r = self.post(self.client, "/lab/login", "admin", "wrong")
        self.assertEqual(r.status_code, 401)
        self.assertEqual(self.client.get("/admin", base_url="https://localhost").status_code, 401)

    def test_get_login_without_cookie_does_not_crash(self):
        self.assertEqual(self.client.get("/lab/login", base_url="https://localhost").status_code, 401)

    def test_missing_csrf_token_rejected_for_both_apps(self):
        for client, path in ((self.client, "/lab/login"), (self.sql_client, "/lab")):
            r = client.post(path, data={"username": "admin", "password": self.password}, base_url="https://localhost")
            self.assertEqual(r.status_code, 400)

    def test_wrong_and_unicode_csrf_tokens_rejected(self):
        self.token(self.client)
        for value in ("wrong", "\u2603"):
            r = self.client.post("/lab/login", data={"csrf_token": value}, base_url="https://localhost")
            self.assertEqual(r.status_code, 400)

    def test_logout_clears_access(self):
        self.login("admin")
        token = self.token(self.client)
        r = self.client.post("/logout", data={"csrf_token": token}, base_url="https://localhost")
        self.assertEqual(r.status_code, 303)
        self.assertEqual(self.client.get("/admin", base_url="https://localhost").status_code, 401)

    def test_cookie_has_secure_flags(self):
        token = self.token(self.client)
        r = self.client.post("/lab/login", data={"username": "jack", "password": self.password, "csrf_token": token}, base_url="https://localhost")
        header = r.headers["Set-Cookie"]
        for flag in ("Secure", "HttpOnly", "SameSite=Lax"):
            self.assertIn(flag, header)

    def test_passwords_are_salted_hashes(self):
        with closing(sqlite3.connect(self.database)) as db:
            hashes = [row[0] for row in db.execute("SELECT password_hash FROM users")]
        self.assertTrue(all(value.startswith("scrypt:") for value in hashes))
        self.assertTrue(all(self.password not in value for value in hashes))
        self.assertEqual(len(set(hashes)), len(hashes))

    def test_known_original_default_credentials_rejected(self):
        for name, password in (("jack", "jacktheripper"), ("admin", "admin_pass")):
            self.assertEqual(self.post(self.client, "/lab/login", name, password).status_code, 401)

    def test_overlong_input_rejected(self):
        self.assertEqual(self.post(self.sql_client, "/lab", "a" * 81, self.password).status_code, 401)
        self.assertEqual(self.post(self.sql_client, "/lab", "admin", "x" * 257).status_code, 401)

    def test_request_size_capped(self):
        r = self.client.post("/lab/login", data={"username": "a" * 17000}, base_url="https://localhost")
        self.assertEqual(r.status_code, 413)

    def test_template_escapes_user_controlled_name(self):
        r = self.post(self.sql_client, "/lab", "<script>alert(1)</script>", self.password)
        self.assertEqual(r.status_code, 200)
        self.assertNotIn(b"<script>alert(1)</script>", r.data)
        self.assertIn(b"&lt;script&gt;", r.data)

    def test_startup_requires_secret_and_debug_is_off(self):
        for factory in (sql_app, access_app):
            with self.assertRaises(ValueError):
                factory({"SECRET_KEY": None})
            self.assertFalse(factory(self.config).debug)


if __name__ == "__main__":
    unittest.main(verbosity=2)
