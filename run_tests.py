"""Test runner for login_skeleton.py using a fake clock (no real 5-minute wait)."""
import login_skeleton as ls

fake_time = [1000.0]
ls.now = lambda: fake_time[0]

results = []

def check(name, actual, expected, note=""):
    ok = actual == expected
    results.append((name, ok, actual, expected, note))
    status = "PASS" if ok else "FAIL"
    print(f"[{status}] {name}: {actual!r} (expected {expected!r}) {note}")

# Start fresh: reset users and log
ls.user_database = {}
import os
if os.path.exists(ls.LOG_FILE_PATH):
    os.remove(ls.LOG_FILE_PATH)

ls.register_user("demo", "Practice-Only-Pass-1")

# Test 1: correct password -> Welcome; counter 0
r = ls.login("demo", "Practice-Only-Pass-1")
check("T1 correct password", r, "Welcome, demo!",
      f"failed={ls.user_database['demo']['failed']}")

# Test 2: wrong password twice -> same message both times, not locked
r1 = ls.login("demo", "wrong1")
r2 = ls.login("demo", "wrong2")
check("T2a first wrong", r1, ls.GENERIC_FAILURE_MESSAGE,
      f"failed={ls.user_database['demo']['failed']}")
check("T2b second wrong", r2, ls.GENERIC_FAILURE_MESSAGE,
      f"failed={ls.user_database['demo']['failed']}")
assert not ls.user_database["demo"]["locked_until"], "should not be locked yet"

# Test 3: correct password -> Welcome; counter back to 0
r = ls.login("demo", "Practice-Only-Pass-1")
check("T3 correct after 2 wrong", r, "Welcome, demo!",
      f"failed={ls.user_database['demo']['failed']}")
assert ls.user_database["demo"]["failed"] == 0

# Test 4: wrong password 3 times -> third locks and says for how long
for _ in range(3):
    ls.login("demo", "wrong")
check("T4 third wrong locks", ls.user_database["demo"]["failed"], ls.MAX_WRONG_ATTEMPTS,
      f"locked_until={ls.user_database['demo']['locked_until']}")
assert ls.user_database["demo"]["locked_until"] == fake_time[0] + ls.LOCK_DURATION_SECONDS

# Test 5: correct password during lock -> refused with time left
r = ls.login("demo", "Practice-Only-Pass-1")
check("T5 correct during lock", r.startswith("Account locked"), True,
      f"message={r!r}")
assert fake_time[0] < ls.user_database["demo"]["locked_until"]

# Test 6: move clock 5 minutes forward -> correct password works
fake_time[0] += ls.LOCK_DURATION_SECONDS + 1
r = ls.login("demo", "Practice-Only-Pass-1")
check("T6 correct after lock ends", r, "Welcome, demo!",
      f"failed={ls.user_database['demo']['failed']}")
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
import re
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

print()
passed = sum(1 for _, ok, *_ in results if ok)
print(f"Results: {passed}/{len(results)} passed")
for name, ok, actual, expected, note in results:
    if not ok:
        print(f"  FAILED {name}: got {actual!r} expected {expected!r} {note}")
