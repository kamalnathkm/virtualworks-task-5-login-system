"""Login attempt control system.

A practice login system that locks an account for a set time after repeated
wrong passwords. Passwords are never stored as plain text — only as salted
PBKDF2 hashes compared in constant time.

The clock is exposed as a replaceable function (`now`) so tests can simulate
the passage of time without waiting five minutes for a real lock to expire.
"""
import hashlib
import hmac
import os
import time
from datetime import datetime
from getpass import getpass

# --- Security configuration -------------------------------------------------

# PBKDF2 iteration count. Higher = slower to brute-force, but slower to verify.
ITERATIONS = 600_000

# How many wrong passwords are allowed before the account is locked.
MAX_WRONG_ATTEMPTS = 3

# How long an account stays locked after too many wrong attempts (seconds).
LOCK_DURATION_SECONDS = 5 * 60   # 5 minutes

# The one message shown for both unknown users and wrong passwords. Using the
# same message prevents attackers from learning which usernames exist.
GENERIC_FAILURE_MESSAGE = "Wrong username or password."

# Append-only log file: one line per login attempt.
LOG_FILE_PATH = "login_attempts.log"

# Dummy salt used to compute a throwaway hash for unknown usernames. Computing
# a hash on both the known-user and unknown-user code paths keeps response times
# equal, preventing timing-based username enumeration.
DUMMY_SALT = os.urandom(16)

# Replaceable clock. Tests can swap this for a fake clock (see test_plan.md).
now = time.time


# --- Password hashing -------------------------------------------------------

def make_password_hash(password, salt=None):
    """Return (salt, hash) for a password.

    A random 16-byte salt is generated when none is supplied. The same salt
    must be passed back when verifying the password later.
    """
    if salt is None:
        salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS)
    return salt, digest


def check_password(password, salt, stored_hash):
    """Return True if `password` matches the stored hash, False otherwise.

    Uses hmac.compare_digest so the comparison takes the same amount of time
    regardless of how much of the hash matches, preventing timing attacks.
    """
    computed_hash = make_password_hash(password, salt)[1]
    return hmac.compare_digest(computed_hash, stored_hash)


# --- User database ----------------------------------------------------------

# In-memory store: username -> {
#     "salt": bytes,          # random salt used when hashing the password
#     "hash": bytes,          # PBKDF2 hash of the password
#     "failed": int,          # consecutive wrong-attempt counter
#     "locked_until": float,  # timestamp after which the lock expires (0 = unlocked)
# }
user_database = {}


def register_user(username, password):
    """Create a new user entry with a salted password hash."""
    salt, password_hash = make_password_hash(password)
    user_database[username] = {
        "salt": salt,
        "hash": password_hash,
        "failed": 0,
        "locked_until": 0.0,
    }


# --- Logging ----------------------------------------------------------------

def record_attempt(username, succeeded):
    """Append one line to the login attempt log.

    Format: 2026-12-07T10:15:32 username=demo result=FAILURE

    Security notes:
    - Never log passwords, hashes, or salts.
    - The file is opened in append mode so earlier attempts are preserved.
    - An unknown username may actually be a password typed into the username
      box by mistake, so unknown names are logged as "unknown-user" rather
      than recording the raw input.
    """
    timestamp = datetime.now().isoformat(timespec="seconds")

    # Mask unknown usernames: they might be a password entered in the wrong field.
    safe_username = username if username in user_database else "unknown-user"

    result = "SUCCESS" if succeeded else "FAILURE"
    log_line = f"{timestamp} username={safe_username} result={result}\n"

    with open(LOG_FILE_PATH, "a", encoding="utf-8") as log_file:
        log_file.write(log_line)


# --- Login flow -------------------------------------------------------------

def seconds_until_lock_expires(locked_until):
    """Return whole seconds remaining before the lock lifts (rounded up)."""
    remaining = locked_until - now()
    return int(remaining) + 1


def handle_unknown_user(username):
    """An unknown username gets the same message as a wrong password.

    This prevents username enumeration: an attacker cannot tell whether a
    username exists based on the response.

    We also compute a throwaway hash against DUMMY_SALT so the unknown-user
    path takes the same amount of time as the wrong-password path. Without
    this, an attacker could measure response time to distinguish existing
    usernames from non-existent ones (PBKDF2 with 600,000 iterations is slow
    enough to measure).
    """
    make_password_hash("dummy", DUMMY_SALT)
    record_attempt(username, succeeded=False)
    return GENERIC_FAILURE_MESSAGE


def handle_locked_account(username, account):
    """The account is locked; refuse and state how long the lock remains.

    Compute a throwaway hash against DUMMY_SALT so this path takes the same
    amount of time as the unknown-user and wrong-password paths. Without this,
    a locked known user returns instantly while an unknown user waits for a
    PBKDF2 hash, letting attackers distinguish existing usernames by timing.
    """
    make_password_hash("dummy", DUMMY_SALT)
    record_attempt(username, succeeded=False)
    remaining = seconds_until_lock_expires(account["locked_until"])
    return f"Account locked. Try again in {remaining} seconds."


def handle_wrong_password(username, account):
    """Record a failed attempt and lock the account if the limit is reached."""
    account["failed"] += 1
    record_attempt(username, succeeded=False)

    if account["failed"] >= MAX_WRONG_ATTEMPTS:
        # Lock the account for LOCK_DURATION_SECONDS starting now.
        account["locked_until"] = now() + LOCK_DURATION_SECONDS
        return (
            f"{GENERIC_FAILURE_MESSAGE} "
            f"Account locked for {LOCK_DURATION_SECONDS} seconds."
        )

    return GENERIC_FAILURE_MESSAGE


def handle_correct_password(username, account):
    """A correct password resets the counter, clears the lock, and welcomes."""
    account["failed"] = 0
    account["locked_until"] = 0.0
    record_attempt(username, succeeded=True)
    return f"Welcome, {username}!"


def login(username, password):
    """Process a login attempt and return a user-facing message.

    Steps:
    1. Unknown username -> generic failure message (no enumeration).
    2. Account locked -> refuse, show time left.
    3. Wrong password -> increment counter, lock at the limit.
    4. Correct password -> reset counter, clear lock, welcome.
    """
    account = user_database.get(username)

    # Step 1: unknown username — same response as a wrong password.
    if account is None:
        return handle_unknown_user(username)

    # Step 2: locked account — refuse, say how long the lock still lasts.
    if account["locked_until"] and now() < account["locked_until"]:
        return handle_locked_account(username, account)

    # Step 3: wrong password — count it, possibly lock.
    if not check_password(password, account["salt"], account["hash"]):
        return handle_wrong_password(username, account)

    # Step 4: correct password — reset and welcome.
    return handle_correct_password(username, account)


# --- Interactive entry point ------------------------------------------------

if __name__ == "__main__":
    register_user("demo", "Practice-Only-Pass-1")   # made-up practice password only
    print("Practice user: demo (see test_plan.md). Started",
          datetime.now().isoformat(timespec="seconds"))

    while True:
        name = input("Username (blank to quit): ").strip()
        if not name:
            break
        print(login(name, getpass("Password: ")))
