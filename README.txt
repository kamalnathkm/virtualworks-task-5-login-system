VirtualWorks Cyber Security internship
Task 5: Login Attempt Control System
============================================================

A skeleton with secure hashing ready, a 10-test plan with expected results and logging
notes.

WHAT IS INSIDE
--------------
- logging_notes.md
    What to log and what never to log (including the "password typed in the username box"
    problem), with a log line format.
- login_skeleton.py
    A starting point: salted PBKDF2 hashing and a replaceable clock are done; the attempt
    counter, the lock and the log are TODOs.
- test_plan.md
    Ten tests with expected results (lock after 3 wrong tries, refused during the lock,
    works after it, same message for unknown users...), and how to test a 5-minute lock in
    seconds.

USEFUL LINKS
------------
- Python documentation: https://docs.python.org/3/

HOW TO USE THESE FILES
----------------------
1. Complete login_skeleton.py: the counter, the 5-minute lock, the reset after success and
   the log.
2. Run every test in test_plan.md (use the test clock so you do not wait 5 minutes).
3. Put the rules and the test results in your README.

GOOD TO KNOW
------------
- Never type a real password you use anywhere into a practice program.

These files were made by VirtualWorks for internship practice. You may use them in this
task and show your finished work in your portfolio.
