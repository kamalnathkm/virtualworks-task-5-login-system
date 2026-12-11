# Logging notes

Log line format (one line per attempt):

    2026-12-07T10:15:32 username=demo result=FAILURE

- Use ISO 8601 times (datetime.now().isoformat(timespec="seconds")).
- NEVER log passwords, hashes or salts.
- Careful with unknown usernames: people sometimes type their password into the username box by mistake, and a
  log that records every username would then contain a password. Options: log unknown names as "unknown-user",
  or store only a short hash of the username.
- Open the file in append mode ("a") so earlier attempts are kept.
- The log is evidence: it should show the three failures, the lock and the later success in your tests.
