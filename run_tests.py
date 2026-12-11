"""Test runner for login_skeleton.py using a fake clock (no real 5-minute wait).

Uses an isolated temporary log file so the application's real
login_attempts.log is never touched or deleted. Exits with a nonzero status
when any check fails.
"""
import login_skeleton as ls
import os
import re
import sys
import tempfile

fake_time = [1000.0]
ls.now = lambda: fake_time[0]

results = []

# --- Hash call counter (timing-equalization verification) --------------------

_original_make_password_hash = ls.make_password_hash
hash_call_count = [0]


def counting_make_password_hash(password, salt=None):
    hash_call_count[0] += 1
    return _original_make_password_hash(password, salt)


ls.make_password_hash = counting_make_password_hash


def reset_hash_counter():
    hash_call_count[0] = 0


def check_hash_count(expected, note=""):
    check("hash call count == %d" % expected, hash_call_count[0], expected, note)


def check(name, actual, expected, note=""):
    ok = actual == expected
    results.append((name, ok, actual, expected, note))
    status = "PASS" if ok else "FAIL"
    print(f"[{status}] {name}: {actual!r} (expected {expected!r}) {note}")


# --- Isolated temporary log (Findings 2 & 3) --------------------------------

# Remember the real log path so we can verify it is preserved.
real_log_path = ls.LOG_FILE_PATH
real_log_existed_before = os.path.exists(real_log_path)
real_log_content_before = ""
if real_log_existed_before:
    with open(real_log_path, encoding="utf-8") as f:
        real_log_content_before = f.read()

# Point the module at a temporary log so tests never touch the real one.
tmp_log = tempfile.NamedTemporaryFile(
    mode="w", suffix=".log", delete=False, encoding="utf-8"
)
tmp_log_path = tmp_log.name
tmp_log.close()
ls.LOG_FILE_PATH = tmp_log_path

ls.user_database = {}
ls.register_user("demo", "Practice-Only-Pass-1")

# Test 1: correct password -> Welcome; counter 0
reset_hash_counter()
r = ls.login("demo", "Practice-Only-Pass-1")
check("T1 correct password", r, "Welcome, demo!",
      f"failed={ls.user_database['demo']['failed']}")
check_hash_count(1, "correct password computed exactly one hash")

# Test 2: wrong password twice -> same message both times, not locked
reset_hash_counter()
r1 = ls.login("demo", "wrong1")
check_hash_count(1, "first wrong password computed exactly one hash")
reset_hash_counter()
r2 = ls.login("demo", "wrong2")
check_hash_count(1, "second wrong password computed exactly one hash")
check("T2a first wrong", r1, ls.GENERIC_FAILURE_MESSAGE,
      f"failed={ls.user_database['demo']['failed']}")
check("T2b second wrong", r2, ls.GENERIC_FAILURE_MESSAGE,
      f"failed={ls.user_database['demo']['failed']}")
assert not ls.user_database["demo"]["locked_until"], "should not be locked yet"

# Test 3: correct password -> Welcome; counter back to 0
reset_hash_counter()
r = ls.login("demo", "Practice-Only-Pass-1")
check("T3 correct after 2 wrong", r, "Welcome, demo!",
      f"failed={ls.user_database['demo']['failed']}")
check_hash_count(1, "correct password after wrong attempts computed exactly one hash")
assert ls.user_database["demo"]["failed"] == 0

# Test 4: wrong password 3 times -> third locks and says for how long
for i in range(3):
    reset_hash_counter()
    ls.login("demo", "wrong")
    check_hash_count(1, f"wrong attempt {i+1} computed exactly one hash")
check("T4 third wrong locks", ls.user_database["demo"]["failed"], ls.MAX_WRONG_ATTEMPTS,
      f"locked_until={ls.user_database['demo']['locked_until']}")
assert ls.user_database["demo"]["locked_until"] == fake_time[0] + ls.LOCK_DURATION_SECONDS

# Test 5: correct password during lock -> refused with time left
reset_hash_counter()
r = ls.login("demo", "Practice-Only-Pass-1")
check("T5 correct during lock", r.startswith("Account locked"), True,
      f"message={r!r}")
check_hash_count(1, "correct password during lock computed exactly one dummy hash")
assert fake_time[0] < ls.user_database["demo"]["locked_until"]

# Test 6: move clock 5 minutes forward -> correct password works
fake_time[0] += ls.LOCK_DURATION_SECONDS + 1
reset_hash_counter()
r = ls.login("demo", "Practice-Only-Pass-1")
check("T6 correct after lock ends", r, "Welcome, demo!",
      f"failed={ls.user_database['demo']['failed']}")
check_hash_count(1, "correct password after lock computed exactly one hash")
assert ls.user_database["demo"]["failed"] == 0

# Test 7: unknown user -> exactly same message as wrong password
r_unknown = ls.login("nobody", "anything")
r_wrong = ls.login("demo", "wrong")
check("T7 unknown == wrong message", r_unknown, r_wrong,
      f"unknown={r_unknown!r} wrong={r_wrong!r}")

# Test 8: users data only salt + hash, no password
u = ls.user_database["demo"]
check("T8 salt present", "salt" in u, True)
check("T8 hash present", "hash" in u, True)
check("T8 no plain password", "password" not in u, True)

# Test 9: log file lines have time, username, SUCCESS/FAILURE; no passwords
with open(ls.LOG_FILE_PATH, encoding="utf-8") as f:
    lines = [ln.strip() for ln in f if ln.strip()]
check("T9 log has lines", len(lines) > 0, True)
ok_log = all(re.match(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2} username=.+ result=(SUCCESS|FAILURE)$", ln)
             for ln in lines)
check("T9 log line format", ok_log, True)
no_passwords = all("Practice-Only-Pass-1" not in ln and "wrong" not in ln.lower() for ln in lines)
check("T9 no passwords in log", no_passwords, True)
# The unknown user should be logged as unknown-user
has_unknown = any("username=unknown-user" in ln for ln in lines)
check("T9 unknown logged as unknown-user", has_unknown, True)

# Test 10: two users; lock one, the other still logs in
ls.register_user("alice", "alice-pass")
for _ in range(3):
    ls.login("bob", "badpw")  # bob doesn't exist, doesn't matter
# lock alice
for _ in range(3):
    ls.login("alice", "bad")
check("T10 alice locked", ls.user_database["alice"]["locked_until"] > fake_time[0], True)
r = ls.login("demo", "Practice-Only-Pass-1")
check("T10 demo still logs in while alice locked", r, "Welcome, demo!")

# --- Finding 2: verify the real audit log is preserved -----------------------

real_log_preserved = True
if real_log_existed_before:
    with open(real_log_path, encoding="utf-8") as f:
        real_log_content_after = f.read()
    real_log_preserved = real_log_content_after == real_log_content_before
else:
    real_log_preserved = not os.path.exists(real_log_path)
check("T11 real audit log preserved", real_log_preserved, True,
      f"existed_before={real_log_existed_before}")

# Finding 1: unknown username repeated attempts — never lock, always generic.
for _ in range(4):
    reset_hash_counter()
    r = ls.login("nobody", "wrong")
    check_hash_count(1, "each unknown attempt computed exactly one hash")
check("T12 unknown repeated attempts all generic", r, ls.GENERIC_FAILURE_MESSAGE,
      "nobody never in DB, so never locked")
check("T12 unknown never locked",
      "nobody" not in ls.user_database, True)

# Finding 1: unknown username after simulated lock expiry — still generic.
fake_time[0] += ls.LOCK_DURATION_SECONDS + 1
reset_hash_counter()
r = ls.login("nobody", "anything")
check("T13 unknown after lock window still generic", r, ls.GENERIC_FAILURE_MESSAGE,
      "unknown users have no lock state")
check_hash_count(1, "unknown-after-expiry computed exactly one hash")

# Finding 1: side-by-side comparison during lockout.
# Re-lock demo, then probe both known (locked) and unknown during the lock window.
ls.user_database = {}
ls.register_user("demo", "Practice-Only-Pass-1")
for _ in range(3):
    ls.login("demo", "wrong")   # lock demo
assert ls.user_database["demo"]["locked_until"] > fake_time[0]

reset_hash_counter()
r_known_locked = ls.login("demo", "Practice-Only-Pass-1")
check_hash_count(1, "known locked login computed exactly one hash")
reset_hash_counter()
r_unknown_during_lock = ls.login("nobody", "anything")
check_hash_count(1, "unknown during lock computed exactly one hash")
check("T14 known locked returns lock message",
      r_known_locked.startswith("Account locked"), True,
      f"known={r_known_locked!r}")
check("T14 unknown during lock returns generic",
      r_unknown_during_lock == ls.GENERIC_FAILURE_MESSAGE, True,
      f"unknown={r_unknown_during_lock!r}")
# Both paths computed a dummy hash (timing equalized); neither returned a welcome.
check("T14 neither welcomed during lock",
      "Welcome" not in r_known_locked and "Welcome" not in r_unknown_during_lock, True)

# Finding 1: side-by-side comparison after lockout expiry.
fake_time[0] += ls.LOCK_DURATION_SECONDS + 1
reset_hash_counter()
r_known_after = ls.login("demo", "Practice-Only-Pass-1")
check_hash_count(1, "known after expiry computed exactly one hash")
reset_hash_counter()
r_unknown_after = ls.login("nobody", "anything")
check_hash_count(1, "unknown after expiry computed exactly one hash")
check("T15 known after expiry welcomes", r_known_after, "Welcome, demo!",
      f"known={r_known_after!r}")
check("T15 unknown after expiry still generic", r_unknown_after, ls.GENERIC_FAILURE_MESSAGE,
      f"unknown={r_unknown_after!r}")
assert ls.user_database["demo"]["failed"] == 0
assert "nobody" not in ls.user_database

# Finding 1: state safety — unknown users never accumulate in user_database.
for _ in range(10):
    reset_hash_counter()
    ls.login("nobody", "wrong")
    check_hash_count(1, "each unknown attempt computed exactly one hash")
check("T16 unknown never added to user_database",
      "nobody" not in ls.user_database, True)
reset_hash_counter()
check("T16 unknown repeated attempts still generic",
      ls.login("nobody", "wrong") == ls.GENERIC_FAILURE_MESSAGE, True)
check_hash_count(1, "final unknown attempt computed exactly one hash")

# Clean up the temporary log and restore the real log path.
os.remove(tmp_log_path)
ls.LOG_FILE_PATH = real_log_path

# --- Summary -----------------------------------------------------------------

print()
passed = sum(1 for _, ok, *_ in results if ok)
print(f"Results: {passed}/{len(results)} passed")
for name, ok, actual, expected, note in results:
    if not ok:
        print(f"  FAILED {name}: got {actual!r} expected {expected!r} {note}")

# Finding 3: exit nonzero when any check fails.
failures = sum(1 for _, ok, *_ in results if not ok)
sys.exit(1 if failures else 0)
