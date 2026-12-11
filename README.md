# VirtualWorks Cyber Security Internship — Task 5: Login Attempt Control System

A login system that locks an account for a set time after repeated wrong passwords.
Passwords are stored only as salted PBKDF2 hashes — never plain text.

## What is inside

| File | Purpose |
|------|---------|
| `login_skeleton.py` | The login system: salted PBKDF2 hashing, attempt counter, 5-minute lock, reset after success, timing-equalized responses, and logging. |
| `run_tests.py` | Automated test runner that exercises all tests using a fake clock (no real 5-minute wait). Uses an isolated temporary log and exits nonzero on failure. |
| `test_plan.md` | The original 10-test plan with expected results. |
| `logging_notes.md` | What to log and what never to log, with the log line format. |
| `login_attempts.log` | Example log produced by the test run (append-only, one line per attempt). |

## Security rules implemented

1. **Passwords stored only as salted hashes.** `hashlib.pbkdf2_hmac("sha256", ...)` with a fresh random 16-byte salt per user. Comparisons use `hmac.compare_digest` (constant-time).
2. **Lock after 3 wrong attempts.** `MAX_ATTEMPTS = 3`. On the third wrong password the account is locked for `LOCK_SECONDS = 5 * 60` (5 minutes) and the message says how long the lock lasts.
3. **Lock really ends after the set time.** `locked_until = now() + LOCK_SECONDS`; a login during the lock is refused with the seconds remaining. After `locked_until` passes, login works again.
4. **Same message for unknown usernames and wrong passwords.** `"Wrong username or password."` is returned in both cases, so nobody can learn which usernames exist.
5. **Timing-equalized responses.** Every code path (unknown user, locked account, wrong password, correct password) computes exactly one PBKDF2 hash, so attackers cannot distinguish them by response time.
6. **Reset after success.** A correct login sets `failed = 0` and clears `locked_until`.
7. **Logging.** Each attempt is appended to `login_attempts.log` in ISO 8601 format:
   ```
   2026-12-07T10:15:32 username=demo result=FAILURE
   ```
   Never log passwords, hashes, or salts. Unknown usernames (which might be a password typed in the username box) are logged as `unknown-user`. The file is opened in append mode so earlier attempts are kept.

## How to run it

```bash
# 1. Run the interactive program (uses the real clock)
python login_skeleton.py

# 2. Run the full 10-test suite with a fake clock (no 5-minute wait)
python run_tests.py
```

`run_tests.py` replaces `now` with a controllable clock and jumps 5 minutes forward instantly, so all tests complete in seconds. It uses an isolated temporary log file (the real `login_attempts.log` is never touched) and exits with a nonzero status when any check fails.

## Test results

All tests pass. The suite covers the original 10-test plan plus additional enumeration and log-preservation checks (57 individual checks):

| # | Test | Result |
|---|------|--------|
| 1 | `demo` + correct password → Welcome; counter 0 | PASS |
| 2 | `demo` + wrong password twice → same message both times; not locked yet | PASS |
| 3 | `demo` + correct password → Welcome; counter back to 0 | PASS |
| 4 | `demo` + wrong password 3 times → third locks the account and states the lock duration | PASS |
| 5 | `demo` + correct password during the lock → refused, with time left | PASS |
| 6 | Move clock 5 minutes forward → correct password works again | PASS |
| 7 | Unknown user + any password → exactly the same message as a wrong password | PASS |
| 8 | Users data contains only salt and hash — no password anywhere | PASS |
| 9 | `login_attempts.log`: one line per attempt (time, username, SUCCESS/FAILURE); no passwords; unknown users logged as `unknown-user` | PASS |
| 10 | Two users: lock one → the other can still log in | PASS |
| 11 | Real `login_attempts.log` is preserved after test run (isolated temp log used) | PASS |
| 12 | Unknown username repeated attempts → always generic message, never locked | PASS |
| 13 | Unknown username after lock window → still generic message, no lock state | PASS |
| 14 | Known locked user gets lock message during lockout; unknown gets generic; neither welcomed | PASS |
| 15 | After lock expiry: known user welcomed; unknown still gets generic | PASS |
| 16 | Unknown users never added to `user_database`; repeated attempts always generic | PASS |
| 17+ | Hash call count == 1 for every code path (correct password, wrong password, locked account, unknown user) | PASS |

**Overall: 57/57 checks passed.**

The log produced during the run shows the three failures, the lock, and the later success exactly as required by `logging_notes.md`.

## Notes

- Never type a real password you use anywhere into a practice program. `demo` / `Practice-Only-Pass-1` are made-up practice credentials only.
- Every code path (unknown user, locked account, wrong password, correct password) computes exactly one PBKDF2 hash, so response times are equalized and attackers cannot distinguish existing from unknown usernames by timing.
