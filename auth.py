"""Local, single-user session demo. No network or persistent storage."""
import hashlib
import secrets
import time


def derive(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=3,
                          maxmem=64 * 1024**2)


def fingerprint(token):
    return hashlib.sha256(token.encode()).digest()


class Account:
    def __init__(self, password, clock=time.monotonic):
        if len(password) < 12:
            raise ValueError("Минимум 12 символов")
        self.salt = secrets.token_bytes(16)
        self.verifier = derive(password, self.salt)
        self.clock = clock
        self.sessions = {}

    def login(self, password):
        if not secrets.compare_digest(derive(password, self.salt), self.verifier):
            return None
        now = self.clock()
        self.sessions = {key: end for key, end in self.sessions.items() if end > now}
        token = secrets.token_urlsafe(32)
        self.sessions[fingerprint(token)] = now + 900
        return token

    def authorized(self, token):
        if not token:
            return False
        key = fingerprint(token)
        if self.sessions.get(key, 0) <= self.clock():
            self.sessions.pop(key, None)
            return False
        return True

    def logout(self, token):
        self.sessions.pop(fingerprint(token), None)


if __name__ == "__main__":
    from getpass import getpass

    password = getpass("Придумайте учебный пароль (от 12 символов): ")
    if len(password) < 12:
        raise SystemExit("Пароль слишком короткий")
    account = Account(password)
    del password
    session = account.login(getpass("Повторите пароль для входа: "))
    if not session:
        raise SystemExit("Неверный пароль")
    print("Доступ после входа:", account.authorized(session))
    account.logout(session)
    print("Доступ после выхода:", account.authorized(session))
