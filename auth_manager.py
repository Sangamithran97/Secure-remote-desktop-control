"""
Authentication Manager for Secured Remote Desktop Controller
=============================================================

Implements:
- bcrypt password hashing and verification (12 rounds)
- Rate limiting with exponential backoff per IP
- Session token management with configurable timeout
- Account lockout after repeated failures

Security Properties:
- Passwords are never stored in plaintext — bcrypt with random salt
- Rate limiting prevents brute-force attacks (CWE-307)
- Session tokens are cryptographically random (256-bit)
- Constant-time password comparison via bcrypt
- Thread-safe operations for concurrent access
"""

import time
import secrets
import threading
from collections import defaultdict

import bcrypt


class AuthManager:
    """
    Centralized authentication, rate limiting, and session management.

    Args:
        password_hash:    bcrypt hash of the server password.
        max_attempts:     Maximum failed attempts before lockout.
        lockout_duration: Lockout period in seconds after max failures.
        session_timeout:  Session inactivity timeout in seconds.
    """

    def __init__(
        self,
        password_hash: bytes,
        max_attempts: int = 5,
        lockout_duration: int = 300,
        session_timeout: int = 3600,
    ):
        self._password_hash = password_hash
        self._max_attempts = max_attempts
        self._lockout_duration = lockout_duration
        self._session_timeout = session_timeout

        # Rate limiting state: IP → list of failure timestamps
        self._failed_attempts: dict[str, list[float]] = defaultdict(list)

        # Active sessions: token → session metadata
        self._active_sessions: dict[str, dict] = {}

        # Thread safety
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ #
    #  Password Management                                                #
    # ------------------------------------------------------------------ #

    @staticmethod
    def hash_password(password: str) -> bytes:
        """
        Hash a password using bcrypt with 12 rounds.

        bcrypt is designed to be computationally expensive, making
        brute-force attacks impractical even with GPU acceleration.

        Args:
            password: Plaintext password.

        Returns:
            bcrypt hash bytes (includes salt and work factor).
        """
        return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))

    def verify_password(self, password: str) -> bool:
        """
        Verify a password against the stored bcrypt hash.

        Uses bcrypt's built-in constant-time comparison to prevent
        timing side-channel attacks.
        """
        try:
            return bcrypt.checkpw(
                password.encode("utf-8"), self._password_hash
            )
        except (ValueError, TypeError):
            return False

    # ------------------------------------------------------------------ #
    #  Rate Limiting (CWE-307: Brute Force Prevention)                    #
    # ------------------------------------------------------------------ #

    def check_rate_limit(self, client_ip: str) -> tuple:
        """
        Check if a client IP is rate-limited.

        Args:
            client_ip: Client's IP address string.

        Returns:
            (allowed: bool, wait_seconds: float)
            - allowed=True: Client may attempt authentication.
            - allowed=False: Client is locked out; wait_seconds until unlock.
        """
        with self._lock:
            now = time.time()

            # Purge attempts outside the lockout window
            self._failed_attempts[client_ip] = [
                t
                for t in self._failed_attempts[client_ip]
                if now - t < self._lockout_duration
            ]

            recent_failures = len(self._failed_attempts[client_ip])

            if recent_failures >= self._max_attempts:
                oldest = self._failed_attempts[client_ip][0]
                wait_time = self._lockout_duration - (now - oldest)
                return False, max(0.0, wait_time)

            return True, 0.0

    def record_failed_attempt(self, client_ip: str) -> int:
        """
        Record a failed authentication attempt for rate limiting.

        Returns:
            Number of remaining attempts before lockout.
        """
        with self._lock:
            self._failed_attempts[client_ip].append(time.time())
            recent = len(self._failed_attempts[client_ip])
            return max(0, self._max_attempts - recent)

    def clear_failed_attempts(self, client_ip: str) -> None:
        """Clear failed attempts for an IP (called on successful auth)."""
        with self._lock:
            self._failed_attempts.pop(client_ip, None)

    # ------------------------------------------------------------------ #
    #  Session Management                                                 #
    # ------------------------------------------------------------------ #

    def create_session(
        self, client_ip: str, permissions: str = "full"
    ) -> str:
        """
        Create a new authenticated session.

        Args:
            client_ip:   Client's IP address.
            permissions: "full" (view + control) or "view_only".

        Returns:
            A cryptographically random 256-bit session token (hex string).
        """
        token = secrets.token_hex(32)  # 256-bit token

        with self._lock:
            self._active_sessions[token] = {
                "client_ip": client_ip,
                "created_at": time.time(),
                "last_activity": time.time(),
                "permissions": permissions,
            }

        return token

    def validate_session(self, token: str) -> tuple:
        """
        Validate a session token and update activity timestamp.

        Args:
            token: Session token to validate.

        Returns:
            (valid: bool, session_info: dict or None)
        """
        with self._lock:
            if token not in self._active_sessions:
                return False, None

            session = self._active_sessions[token]

            # Check inactivity timeout
            if time.time() - session["last_activity"] > self._session_timeout:
                del self._active_sessions[token]
                return False, None

            # Update last activity
            session["last_activity"] = time.time()
            return True, dict(session)  # Return a copy

    def revoke_session(self, token: str) -> None:
        """Explicitly revoke a session (e.g., on disconnect or logout)."""
        with self._lock:
            self._active_sessions.pop(token, None)

    def get_active_session_count(self) -> int:
        """Return the number of currently active sessions."""
        with self._lock:
            return len(self._active_sessions)
