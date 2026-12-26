# Test results

Run on 2026-12-26 13:47 with Python 3.13.18. **67 of 67 tests passed.**

| No. | Type | Test | Expected | Actual | Result |
|---|---|---|---|---|---|
| H3 | Normal use | Session cookie on the public address | marked Secure, HttpOnly and SameSite=Strict | Secure, HttpOnly, SameSite=Strict | Pass |
| H5 | Normal use | Two visitors use the simulator at the same time | each sees only their own replay | running, idle | Pass |
| I1 | Normal use | Export a scenario to CSV and import it again | all records return unchanged | 254 records, 0 refused | Pass |
| K1 | Normal use | Class battle: one player scans fast, another waits 58 s between ports | fast one caught with 20 points, patient one escapes with 100 and wins | caught with 20 points, place 2, escaped with 100 points, place 1 | Pass |
| K8 | Normal use | QR code for a known address, compared with an independent generator | identical | identical, 33 by 33 cells | Pass |
| L1 | Normal use | Check an untouched log, also after a restart | intact | All 6 lines are intact. | Pass |
| N1 | Normal use | Normal campus day in blocking mode | 0 alerts, 0 connections blocked | 0 alerts, 0 of 310 connections blocked | Pass |
| N2 | Normal use | User mistypes a password twice, then signs in | 0 alerts | 0 alerts | Pass |
| N3 | Normal use | Trusted health monitor contacts every machine, the decoy included | 0 alerts, because the monitor is trusted | 0 alerts | Pass |
| N4 | Normal use | The same monitor after it is removed from the trusted list | host sweep alert, which shows the list matters | ['host_sweep'] | Pass |
| A1 | Attack | Port scan of the exam database and the portal | port_scan alert, later connections stopped | port_scan alert, 40 of 50 attack connections stopped | Pass |
| A2 | Attack | Repeated connection attempts on remote login | repeated_attempts alert, later connections stopped | repeated_attempts alert, 54 of 60 attack connections stopped | Pass |
| A3 | Attack | Host sweep from an infected lab PC | host_sweep alert, later connections stopped | host_sweep alert, 16 of 22 attack connections stopped | Pass |
| A4 | Attack | Slow scan, one port every 32 seconds | slow_scan alert, later connections stopped | slow_scan alert, 13 of 25 attack connections stopped | Pass |
| A5 | Attack | Connection flood from forged addresses | syn_flood alert, later connections stopped | syn_flood alert, 820 of 900 attack connections stopped | Pass |
| A6 | Attack | Known users during a flood | known user gets in, new source is stopped | known user: let in, new source: service shielded | Pass |
| A7 | Attack | Detect-only mode during a port scan | alert raised, nothing blocked | 2 alerts, 0 blocked | Pass |
| A8 | Attack | An alert contains time, source, destination and reason | all four fields and the evidence are present | 203.0.113.5 failed 6 times on 10.10.0.20 port 22 in 5 seconds. The limit is 6 in 30 seconds. | Pass |
| A9 | Attack | Attacker returns after the block has ended | blocked for 120 s, then for 240 s | second block lasts 240 s | Pass |
| B1 | Boundary | 5, then 6 failed attempts with the limit at 6 | 0 alerts, then 1 alert | 0 alerts, then 1 alert | Pass |
| B2 | Boundary | 9, then 10 ports with the limit at 10 | 0 alerts, then 1 alert | 0 alerts, then 1 alert | Pass |
| B3 | Boundary | Sixth failure exactly 30 s, then 29.9 s, after the first | 0 alerts, then 1 alert | 0 alerts, then 1 alert | Pass |
| B4 | Boundary | 50 successful connections to one port | 0 alerts, one port is not a scan | 0 alerts | Pass |
| B5 | Boundary | Connection just before and exactly at the end of a block | stopped, then let in | stopped, then let in | Pass |
| B6 | Boundary | DNS server on the never-block list behaves suspiciously | alert raised, but not blocked | 1 alert, 0 blocks | Pass |
| B7 | Known limit | Scan with one port every 58 s (known weakness) | missed: a false negative | missed, slow_scan from 203.0.113.150 | Pass |
| B8 | Known limit | Forgetful user fails 8 times (known weakness) | blocked by mistake: a false positive | false alarm for 10.10.1.14 (Repeated connection attempts) | Pass |
| B9 | Failure | Detector gives the same alerts when the truth labels are removed | identical alerts, so there is no cheating | identical, 4 alerts each | Pass |
| C1 | Attack | Attack Lab: a fast port scan, then one with 58 s between ports | caught, then escaped | caught, then escaped | Pass |
| C2 | Boundary | Attack Lab: the explanation of an escape names the right numbers | slow scan rule saw 11, the limit is 12 | Port scan rule: the most it saw in 10 seconds was 1, and the limit is 10 different ports. Slow scan rule: the most it saw in 600 seconds was 11, and the limit is 12 different ports. | Pass |
| C3 | Boundary | Attack Lab: 36 attacks, comparing each result with the calculated limit | all results agree with the calculation | 36 of 36 agree | Pass |
| C4 | Failure | Attack Lab: unknown attack, outside target, 9,999 ports, gap of 0 | all four refused | 4 of 4 refused | Pass |
| D1 | Attack | Attacker knocks once a minute, with the decoy rule on, then off | caught by the decoy alone, missed without it | caught by decoy_contact, then missed | Pass |
| D2 | Boundary | 20 half-open connections to the decoy, which may carry forged addresses | nobody is blocked, because the address may be innocent | 0 alerts, 0 blocks | Pass |
| H1 | Attack | Stranger tries the first-time setup, and signs up asking to be admin | setup refused (403), account is only an analyst | 403, role analyst, security log refused (403) | Pass |
| H2 | Attack | Public host name, another host name, and the health check | 200, 403, 200 | [200, 403, 200] | Pass |
| H4 | Failure | Sign up as admin, with a used name, and with a short password | all refused (400) | [400, 400, 400] | Pass |
| I2 | Failure | Rows with a bad address, port, outcome, time, or too few columns | 5 rows refused, the good row accepted | 5 refused, 1 accepted | Pass |
| I3 | Failure | Traffic from a real public address | refused, lab addresses only | address is outside the lab ranges (private or documentation only) | Pass |
| I4 | Failure | Empty file, wrong columns, oversized file | all three refused | missing columns; missing columns; file is larger than 2 MB | Pass |
| K2 | Attack | Class battle: analyst opens a battle, wrong code, attack without joining | 403, 400, 401 | [403, 400, 401] | Pass |
| K3 | Attack | Class battle: a player's code is used to read traffic, rules and log | all refused (401) | [401, 401, 401, 401] | Pass |
| K4 | Failure | Class battle: nickname with markup, one letter, 17 letters, and one in use | all refused (400) | [400, 400, 400, 400] | Pass |
| K5 | Boundary | Class battle: 60 players join, then one more | 60 accepted, the 61st refused | 60 accepted, 1 refused | Pass |
| K6 | Boundary | Class battle: attack before the start, twice at once, and a flood of 601 | 400, then 200 and 400, then 400 | [400, 200, 400, 400] | Pass |
| K7 | Failure | Class battle: the host removes a player who then attacks | refused (401), and the removal is in the log | refused (401), removal logged | Pass |
| K9 | Failure | Rules file saved before the decoy rule existed | loaded, with the decoy rule added | loaded, limit of 15 kept, decoy added | Pass |
| L2 | Attack | Change one word in line 3 | tampering found at line 3 | Tampering found at line 3: the content was changed after it was written. | Pass |
| L3 | Attack | Delete line 3 | tampering found at line 3 | Tampering found at line 3: a line before it was removed or moved. | Pass |
| L4 | Attack | Cut the last two lines | tampering found at the end | Tampering found at line 4: lines were cut from the end. | Pass |
| L5 | Failure | A programming mistake passes a password to the log | the password is not stored | stored as [removed] | Pass |
| S1 | Attack | Look for passwords in the accounts file | only salted hashes are found | no password found, 2 different salts | Pass |
| S2 | Boundary | 4 wrong passwords, a 5th, the right one while locked, and after 60 s | refused, locked, still locked, signed in | refused, locked, still locked, signed in | Pass |
| S3 | Boundary | Session left idle for 30 minutes, then one second longer | valid, then ended | valid, then ended | Pass |
| S4 | Attack | Run the first-time setup a second time | refused | Setup has already been done. | Pass |
| S5 | Failure | Message after a wrong password, for a real and an invented username | asks to try again, shows tries left, same text for both | Incorrect username or password. Please try again. 4 tries left before a 60-second lock. | Pass |
| S6 | Boundary | 21 sign-ups within one minute, then one more a minute later | the 21st is refused, the later one works | 20 accepted, 21st refused, later one accepted | Pass |
| S7 | Boundary | All 25 replay places are in use, and later one is left idle | 26th user waits, then gets the idle place | busy, then let in | Pass |
| W1 | Attack | Read the traffic, rules and log without signing in | all refused (401) | [401, 401, 401] | Pass |
| W2 | Attack | Analyst tries to change rules, unblock, and read the log | all refused (403) and logged | [403, 403, 403], 3 denials in the log | Pass |
| W3 | Attack | Request forged by another website, and a foreign host name | both refused (403) | [403, 403] | Pass |
| W4 | Attack | Ask the web server for the accounts file | not found (404) | [404, 404] | Pass |
| W5 | Boundary | Admin enters limits of 0, 501 and text | all refused (400), rules unchanged | [400, 400, 400] | Pass |
| W6 | Failure | Broken JSON, a list, and an oversized request | refused (400, 400, 413), server keeps running | [400, 400, 413], still answering | Pass |
| W7 | Attack | Play a port scan through the web interface and read the alert | alert and block in the dashboard and in an intact log | alert at 2026-01-15T09:00:23.150Z, 40 blocked, log intact | Pass |
| W8 | Failure | Search the finished log for passwords and session codes | none found | none found | Pass |
| W9 | Attack | Launch an Attack Lab attack through the web interface | caught, and the result appears only at the end | no early result, then caught after 5.0 s | Pass |

## Evaluation with the default rules

| Traffic | Attacks caught | Missed | False alarms | Attack connections stopped | Normal connections stopped |
|---|---|---|---|---|---|
| Normal campus day | 0 | 0 | 0 | 0 of 0 | 0 of 310 |
| Port scan | 1 | 0 | 0 | 40 of 50 | 0 of 204 |
| Repeated connection attempts | 1 | 0 | 0 | 54 of 60 | 0 of 249 |
| Host sweep from inside | 1 | 0 | 0 | 16 of 22 | 15 of 191 |
| Slow, quiet scan | 1 | 0 | 0 | 13 of 25 | 0 of 426 |
| Connection flood | 1 | 0 | 0 | 820 of 900 | 2 of 300 |
| Decoy trap | 1 | 0 | 0 | 2 of 7 | 0 of 466 |
| Full attack story | 4 | 0 | 0 | 879 of 981 | 0 of 476 |
| Hard cases | 0 | 1 | 1 | 0 of 25 | 12 of 635 |

Precision 91%, recall 91%, false positive rate 1.2%. One attacker counts once, one harmless source counts once.

Tests marked *Known limit* pass when the weakness shows up as documented. All traffic was
written for this project, so these numbers do not predict accuracy on a real network.
