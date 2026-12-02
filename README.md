import time
import hashlib


def hash_password(password: str) -> str:
    """Return a SHA-256 hash of the password."""
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


class LoginAttemptControlSystem:
    def __init__(self, max_attempts: int = 3, lockout_duration: int = 30):
        self.max_attempts = max_attempts
        self.lockout_duration = lockout_duration

        # Pre-registered demo user credentials (username -> hashed password)
        self.users = {
            "admin": hash_password("Admin@123"),
            "divya": hash_password("CyberSec@2026"),
        }

        # Track failed attempt counts and lockout expiry timestamps
        self.failed_attempts: dict[str, int] = {}
        self.lockout_until: dict[str, float] = {}

    def is_locked(self, username: str) -> tuple[bool, int]:
        """Check if a user account is currently locked and return remaining seconds."""
        expiry = self.lockout_until.get(username, 0)
        remaining = int(expiry - time.time())

        if remaining > 0:
            return True, remaining

        # Clear expired lockout automatically
        if username in self.lockout_until:
            del self.lockout_until[username]
            self.failed_attempts[username] = 0

        return False, 0

    def authenticate(self, username: str, password: str) -> str:
        """Validate login credentials while enforcing brute-force rate limits."""
        locked, remaining = self.is_locked(username)
        if locked:
            return (
                f"[ACCESS DENIED] Account '{username}' is temporarily locked. "
                f"Try again in {remaining} second(s)."
            )

        stored_hash = self.users.get(username)
        if stored_hash and stored_hash == hash_password(password):
            self.failed_attempts[username] = 0
            return f"[SUCCESS] Welcome, {username}! Login successful."

        # Record failed attempt
        attempts = self.failed_attempts.get(username, 0) + 1
        self.failed_attempts[username] = attempts

        if attempts >= self.max_attempts:
            self.lockout_until[username] = time.time() + self.lockout_duration
            return (
                f"[LOCKED] Maximum failed attempts ({self.max_attempts}) reached for '{username}'. "
                f"Access restricted for {self.lockout_duration} seconds."
            )

        remaining_tries = self.max_attempts - attempts
        return (
            f"[FAILED] Invalid username or password. "
            f"{remaining_tries} attempt(s) remaining before temporary lockout."
        )


def main():
    system = LoginAttemptControlSystem(max_attempts=3, lockout_duration=30)

    print("=== Login Attempt Control System ===")
    print("Demo Accounts -> admin / Admin@123 | divya / CyberSec@2026")
    print("Type 'exit' as username to quit.\n")

    while True:
        username = input("Username: ").strip()
        if username.lower() == "exit":
            print("Exiting system.")
            break

        password = input("Password: ").strip()
        status_message = system.authenticate(username, password)
        print(status_message + "\n")


if __name__ == "__main__":
    main()
