import secrets
import unittest

from auth import Account


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.now = 100
        self.password = secrets.token_urlsafe()
        self.account = Account(self.password, clock=lambda: self.now)

    def test_wrong_password(self):
        self.assertIsNone(self.account.login("wrong"))
        self.assertFalse(self.account.sessions)

    def test_expiry(self):
        token = self.account.login(self.password)
        self.now += 899
        self.assertTrue(self.account.authorized(token))
        self.now += 1
        self.assertFalse(self.account.authorized(token))

    def test_logout_only_revokes_one_session(self):
        first = self.account.login(self.password)
        second = self.account.login(self.password)
        self.account.logout(first)
        self.assertFalse(self.account.authorized(first))
        self.assertTrue(self.account.authorized(second))

    def test_unknown_token(self):
        self.assertFalse(self.account.authorized(secrets.token_urlsafe(32)))

    def test_short_password(self):
        with self.assertRaises(ValueError):
            Account("short")
