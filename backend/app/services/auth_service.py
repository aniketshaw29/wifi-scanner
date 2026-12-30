import base64
import hashlib
import hmac
import secrets
import time
from collections import deque
from datetime import timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.db import utc_now
from app.models.system import AuthConfig, AuthSession

_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SALT_BYTES = 16


def hash_passcode(passcode: str) -> str:
    salt = secrets.token_bytes(_SALT_BYTES)
    digest = hashlib.scrypt(
        passcode.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    )
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    digest_b64 = base64.urlsafe_b64encode(digest).decode("ascii")
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt_b64}${digest_b64}"


def verify_passcode(passcode: str, stored_hash: str) -> bool:
    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        salt = base64.urlsafe_b64decode(parts[4].encode("ascii"))
        expected = base64.urlsafe_b64decode(parts[5].encode("ascii"))
    except (ValueError, TypeError):
        return False

    derived = hashlib.scrypt(
        passcode.encode("utf-8"),
        salt=salt,
        n=n,
        r=r,
        p=p,
        dklen=len(expected),
    )
    return hmac.compare_digest(derived, expected)


def hash_session_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


class LoginRateLimiter:
    """Simple in-memory sliding-window limiter for local passcode attempts."""

    def __init__(self, max_attempts: int = 10, window_seconds: int = 60) -> None:
        self._max_attempts = max_attempts
        self._window_seconds = window_seconds
        self._failures: dict[str, deque[float]] = {}

    def _prune(self, key: str, now: float) -> deque[float]:
        bucket = self._failures.setdefault(key, deque())
        cutoff = now - self._window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        return bucket

    def is_limited(self, key: str) -> bool:
        bucket = self._prune(key, time.monotonic())
        return len(bucket) >= self._max_attempts

    def record_failure(self, key: str) -> None:
        bucket = self._prune(key, time.monotonic())
        bucket.append(time.monotonic())

    def reset(self, key: str) -> None:
        self._failures.pop(key, None)


class AuthService:
    """Manages local passcode configuration and hashed SQLite session tokens."""

    def __init__(self, session_ttl_hours: int = 168) -> None:
        self._session_ttl_hours = session_ttl_hours

    def is_configured(self, db: Session) -> bool:
        return db.scalar(select(AuthConfig.id).where(AuthConfig.id == 1)) is not None

    def setup_passcode(self, db: Session, passcode: str) -> str:
        if self.is_configured(db):
            raise ValueError("Passcode is already configured.")
        config = AuthConfig(id=1, passcode_hash=hash_passcode(passcode))
        db.add(config)
        db.flush()
        raw_token = self._create_session(db)
        db.commit()
        return raw_token

    def authenticate(self, db: Session, passcode: str) -> str | None:
        config = db.scalar(select(AuthConfig).where(AuthConfig.id == 1))
        if config is None:
            return None
        if not verify_passcode(passcode, config.passcode_hash):
            return None
        self.purge_expired_sessions(db)
        raw_token = self._create_session(db)
        db.commit()
        return raw_token

    def is_session_valid(self, db: Session, raw_token: str | None) -> bool:
        if not raw_token:
            return False
        token_hash = hash_session_token(raw_token)
        session = db.scalar(select(AuthSession).where(AuthSession.token_hash == token_hash))
        if session is None:
            return False
        if session.expires_at <= utc_now():
            db.delete(session)
            db.commit()
            return False
        return True

    def revoke_session(self, db: Session, raw_token: str | None) -> None:
        if not raw_token:
            return
        token_hash = hash_session_token(raw_token)
        db.execute(delete(AuthSession).where(AuthSession.token_hash == token_hash))
        db.commit()

    def purge_expired_sessions(self, db: Session) -> int:
        result = db.execute(delete(AuthSession).where(AuthSession.expires_at <= utc_now()))
        return int(result.rowcount or 0)

    def _create_session(self, db: Session) -> str:
        raw_token = secrets.token_urlsafe(32)
        expires_at = utc_now() + timedelta(hours=self._session_ttl_hours)
        db.add(AuthSession(token_hash=hash_session_token(raw_token), expires_at=expires_at))
        return raw_token
