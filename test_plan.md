# Test plan

Practice user: demo / Practice-Only-Pass-1 (made up). Rules: 3 wrong attempts lock the account for 5 minutes.

| # | Do this | Expected |
|---|---|---|
| 1 | demo + correct password | Welcome; counter 0 |
| 2 | demo + wrong password, twice | "Wrong username or password." both times; not locked yet |
| 3 | demo + correct password | Welcome; counter back to 0 |
| 4 | demo + wrong password, 3 times | Third try locks the account and says for how long |
| 5 | demo + CORRECT password during the lock | Refused, with the time left |
| 6 | Move the clock 5 minutes forward (see below), demo + correct password | Welcome |
| 7 | unknown-user + any password | Exactly the same message as a wrong password |
| 8 | Look at the users data | Only salt and hash: no password anywhere |
| 9 | Look at login_attempts.log | One line per attempt: time, username, SUCCESS or FAILURE; no passwords |
| 10 | Two users: lock one | The other user can still log in |

## Testing a 5-minute lock without waiting 5 minutes
The skeleton reads the time through a function called now. In a test, replace it:

```python
import login_system as ls

fake_time = [1000.0]
ls.now = lambda: fake_time[0]
# ... three wrong attempts ...
fake_time[0] += 5 * 60 + 1      # jump 5 minutes and 1 second forward
```

Extra: an unknown username returns faster than a wrong password, because no hash is computed. Attackers can measure
this. Computing a hash anyway (against a dummy salt) makes both cases take the same time.
