# Attack Replay Theatre

A network intrusion detection and prevention simulator for the Information Security PBL (Option 2).
Simulated traffic plays on a live map. Six rules spot attacks, explain why, and a simulated firewall
blocks them. No packet is ever sent, captured or scanned.

**What makes it different:** a live **class battle**. Classmates scan a QR code, attack the imaginary campus from
their phones all at once, and one firewall defends it on the projector. A **decoy server** exposes attackers who are
too slow for every counting rule.

**Live demo:** https://attack-replay-theatre.onrender.com

Create an account to try it as an analyst. If the site has been asleep, the first visit takes about a minute.

## Start it (Windows)

1. Double-click `START.bat`. It needs Python 3.10 or newer and installs nothing.
2. The browser opens. On the first run, create an admin and an analyst password (made-up ones).
3. Sign in, choose **Full attack story**, and press **Play**, or press **Guided demo**.

Close the black window to stop. Forgot the passwords? Open a terminal in this folder and run
`python run.py --reset-accounts`. To run the tests, double-click `RUN_TESTS.bat`.

## What is inside

- **Live replay**: attacks move across a network map and are stopped at the firewall. Every alert shows its evidence.
- **Attack Lab**: design your own attack, guess whether it will be caught, and find out why it was or was not.
- **Class battle** (admin): up to 60 players join by QR code, without an account. Up to 100 points for an attack nobody notices.
- **Decoy server**: a fake server that nobody honest visits. One touch is enough to block the source.
- **Evaluation**: caught, missed and false alarms, plus what would happen with other limits.
- **Report**: an incident report of the latest replay, to print or save as PDF.
- **Rules** and **Security log**: the admin changes the limits and checks the log for tampering.

## Five-minute demo

Sign in as admin and press **Guided demo**. It plays the eight steps for you and gives you the words to say:

1. **A normal day**: nothing is flagged, not even the user who mistypes a password twice.
2. **An attack nobody stops**: detect only, so all 50 attack connections get through.
3. **The same attack, with blocking**: only 10 get through.
4. **A flood from forged addresses**: the service is shielded.
5. **A trap for patient attackers**: a very slow attacker is exposed by touching the decoy.
6. **How good is it, honestly?**: the missed attack and the false alarm.
7. **Can someone hide the evidence?**: a changed line in a copy of the log is found.
8. **Your turn**: the audience designs an attack in the Attack Lab.

To finish, open **Class battle** on the online version, press **Open a battle**, and let the class scan the code.
Phones cannot reach a copy that runs on your own computer.

Two extras: type a wrong password at sign-in to show the lockout, and sign in as the analyst to show
that the rules are read-only and the log is refused.

![Live replay](docs/screenshots/live-repeated-attempts.png)

## Import your own traffic

CSV with the columns `timestamp, src_ip, dst_ip, dst_port, protocol, outcome, bytes`, and optionally
`label`. Outcomes: OK, REJECTED, HALF_OPEN, AUTH_FAIL. Only private and documentation addresses are
accepted. Examples are in `data/samples/`; `with_bad_rows.csv` shows the input validation.

## Put it online (Render)

Create a Render **Web Service** from this repository with these settings:

| Setting | Value |
|---|---|
| Language | Python 3 |
| Build command | `python --version` |
| Start command | `python run.py` |
| Health check path | `/healthz` |
| Environment | `ADMIN_PASSWORD`, at least 10 characters, without the word "admin" |

Visitors create their own account and are always analysts. Only the owner, who sets `ADMIN_PASSWORD`, is admin.
Each user has a private replay. The session cookie is sent over HTTPS only. On the free plan the service
sleeps after 15 idle minutes and forgets visitor accounts, the log and changed rules.

## Where things are

See `docs/Project_Structure.pdf` for the architecture, threat model and file map, and
`docs/TEST_RESULTS.md` for the test results. This is a teaching prototype, not a product.

## License

MIT License. See [LICENSE](LICENSE).
