# Attack Replay Theatre

A network intrusion detection and prevention simulator for the Information Security PBL (Option 2).
Simulated traffic plays on a live map. Five rules spot attacks, explain why, and a simulated firewall
blocks them. No packet is ever sent, captured or scanned.

## Start it (Windows)

1. Double-click `START.bat`. It needs Python 3.10 or newer and installs nothing.
2. The browser opens. On the first run, create an admin and an analyst password (made-up ones).
3. Sign in, choose **Full attack story**, and press **Play**.

Close the black window to stop. Forgot the passwords? Open a terminal in this folder and run
`python run.py --reset-accounts`. To run the tests, double-click `RUN_TESTS.bat`.

## Five-minute demo

1. **Normal campus day**: nothing is flagged, not even the user who mistypes a password twice.
2. **Port scan**, *Detect only*: alerts appear, but all 50 attack connections get through.
3. The same with *Detect and block*: only 10 get through. Click the alert to show the evidence.
4. **Full attack story**: four attackers in a row, ending with a flood that is shielded.
5. **Evaluation**: show the missed attack and the false alarm, then the "what if" chart.
6. **Security log**: press *Try to tamper with a copy*, then *Check the log*.
7. Sign in as the analyst: the rules are read-only and the log is refused.

## Import your own traffic

CSV with the columns `timestamp, src_ip, dst_ip, dst_port, protocol, outcome, bytes`, and optionally
`label`. Outcomes: OK, REJECTED, HALF_OPEN, AUTH_FAIL. Only private and documentation addresses are
accepted. Examples are in `data/samples/`; `with_bad_rows.csv` shows the input validation.

## Where things are

See `docs/Project_Structure.pdf` for the architecture, threat model and file map, and
`docs/TEST_RESULTS.md` for the test results. This is a teaching prototype, not a product.
