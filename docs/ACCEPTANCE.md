# Cyber Chowki: acceptance table (end of Increment 5)

How to read this: **PASS** = checked by an automated test that runs in `ctest` (name given). **PASS (manual)** = checked by a person or by me on the real VM, not repeatable by a command.
**PARTIAL** = part of it works, part does not. **NOT VERIFIED** = built, but never run against the real thing. Nothing here is marked PASS on the strength of reading the code alone.

Test suites (all pass): core 76, console 603, ui 36, ssh 56, helper 17, agent 189, net 65 (real TLS, real Agent binary), plus `names` and `noshell` scans. Run `ctest --test-dir build`.
Section numbers refer to the test blocks in `tests/console_tests.cpp` (the block comments name the requirement).

## Security requirements S-1 to S-25 (SPEC section 4)

| ID | Result | How it was checked |
|---|---|---|
| S-1 Argon2id password hash | PASS | `console`: stored hash starts `$argon2id$`, never contains the password, random salt, verify right/wrong; the audit log is scanned and holds no password (also after a password change) |
| S-2 Master key and sub-keys | PASS | `console`: same password and salt give the same key, subkeys differ; the database file is not a plain SQLite file, has no readable company name, and does not open with a wrong key. Password change re-keys the database (block 3) |
| S-3 Files 0600, directory 0700 | PASS | `console` hardening block: after setup, login, password change, Gmail sender, backup and a user, the data directory is 0700 and **every** file in it is 0600. Agent files 0600 in `net`; the Agent's directories are created 0700 by `setup-user-pc.sh` (dry run) |
| S-4 OTP 6 digits, 5 min, single use, memory only | PASS | `console` OTP block (length, digits, expiry at exactly 300 s, single use, 5-try limit, 50 codes differ); hardening block searches every file on disk for the code and finds none |
| S-5 Lockout 3 strikes, 5 min, persists | PASS | `console` lockout block: 3 failures lock for 300 s, state survives a restart, file is 0600, an edited state file is detected, right password refused while locked |
| S-6 Backup codes | PASS | `console`: 8 unique codes, only HMAC hashes stored, one-time use. Changing the password replaces them (old codes stop working, new ones work). TOTP (optional extra): not built |
| S-7 Reset organization | PASS | `console`: wrong password, wrong company name, wrong code are all refused; success wipes data, keeps and extends the audit log, which still verifies. After a successful reset the app creates an "Organization reset" report (code in `console/main.cpp`; **not run by me**, because it needs the GUI dialog) |
| S-8 Audit tamper evidence | PASS | `core` and `console` block 1: editing one row flags exactly that row; deleting a middle row gives a broken link and a checkpoint mismatch; truncating the tail is caught; the checkpoint is HMAC-protected. A password change refuses to run on a log that does not verify |
| S-9 No shell strings | PASS | `noshell` scans core, console and agent for `system()`, `popen()`, `execl*`, `execvp`, `sh -c` and single-string `QProcess`; none found. The Nmap scan uses `QProcess` with an argument list; the Agent uses `execve` with a fixed path and an argument array; SSH uses libssh |
| S-10 Private IPs, no duplicates, max 10 | PASS | `core` and `console` Increment 2 blocks (public, loopback, link-local, multicast, `192.168.1.256`, duplicates, 10-user limit) |
| S-11 Identity by device ID | PASS | `console` Increment 4 block: an Agent connecting from a new private IP updates the stored IP and clears the pinned SSH host key; commands go to the connection of the device ID, never to an IP |
| S-12 Whitelist only | PASS | `agent` (every command with good and bad arguments, unknown command, injection strings), `ssh` and `helper` (shared cases file), `net` (refused commands are logged) |
| S-13 Isolation never locks the admin out; auto-reverts | PASS, rules by test; real firewall manual | `agent`: generated rules always allow loopback, established, Console IP and TLS port, and SSH from the Console; timer reverts, also after a restart. **PASS (manual):** the admin ran isolate and release on the VM. Not testable in `ctest` because `nft` needs root |
| S-14 Heartbeat 30 s, Offline after 90 s, Restart=always | PASS | `console` (fake clock: Offline at 90 s, last data kept, back Online with an audit entry); setup script unit text has `Restart=always`. **PASS (manual):** the Agent was stopped on the VM, the PC went Offline, then Online after restart |
| S-15 TLS 1.3, pinned certificate, per-device key | PASS | `net`: TLS 1.2 client refused, wrong fingerprint refused, rogue clients closed. **PASS (manual):** on the real VM an impostor Console with another certificate was refused (0 bytes sent) |
| S-16 Enrollment token | PASS | `console` and `net`: 32 random bytes stored hashed, 15 minutes, single use, burned after use, unused after a failed (wrong fingerprint) attempt |
| S-17 Never send file contents | PASS | `agent` protocol check: the alert message has only path, hash, size, type, entropy, reason (no `content`/`data` field); `net` alert is metadata only |
| S-18 Secrets encrypted or 0600, never in logs | PASS | `console` hardening block: Gmail app password, both admin passwords, the backup passphrase and all backup codes are absent from every file on disk and from the audit log; Gmail password and SSH keys live in the encrypted database; device keys never in logs (`net`). Residual: the Agent's device key sits in a 0600 root file on the user PC (see LIMITATIONS 29) |
| S-19 Confirmation before any change on a PC | PASS (manual), partly by reading code | Every Delete, Quarantine, Isolate, Release, Close/Open port, permission change, restore and password change asks first. The admin used the malware actions (quarantine, delete, isolate, release) in the live app; the other dialogs I checked in the code only. There is no automated UI test for the confirmations |
| S-20 Previous value remembered, rollback | PASS | `console` PcAdmin block: previous value stored, undo restores it, audit entry written |
| S-21 SSH: dedicated account, key only, one key per PC | PASS (code, tests) | `console` key-store block (encrypted in the database, one pair per PC, cascade delete), `setup-user-pc.sh` dry run. Real SSH change and undo on the VM were not separately confirmed in this increment |
| S-22 SSH host keys pinned | PASS | `ssh`: a changed host key is refused and nothing is sent |
| S-23 No free-form SSH commands | PASS | `helper` (17) and `ssh` (56): strict grammar, injection strings rejected, Console and helper agree on a shared cases file |
| S-24 Least privilege on user PCs | PARTIAL | The script writes the sudoers rule for the helper only, a forced-command `authorized_keys` entry with no PTY and no forwarding, and a firewall rule allowing port 22 only from the Console. Verified by dry run and by the admin running it on the VM; the effective rules on the VM were not inspected by me |
| S-25 Per-device HMAC, replay protection | PASS | `agent`, `console`, `net`: bad MAC, stale timestamp (> 60 s), reused or lower id (also after an Agent restart) are rejected |

## Final checklist (SPEC Appendix B)

| Item | Result | Evidence |
|---|---|---|
| First-run setup with live password checker and backup codes | PASS | `console` setup block; the checker list is also on the Settings page (screenshot) |
| Login: Argon2id, OTP `dev` and `gmail`, lockout persists | PARTIAL | Dev mode and lockout: PASS. **Gmail: NOT VERIFIED against real Gmail** (see below); the code path is tested with a fake mailer only |
| Reset organization needs password + OTP/backup code + company name | PASS | `console` reset block |
| Users: private IP, no duplicates, max 10, cascade delete, device-ID identity | PASS | `console` Increment 2 and 4 blocks |
| Real Nmap TCP and UDP scan, severity, tooltips, close/open port via SSH | PASS (parser, logic); live scan not re-checked by me | Parser fixture with open, closed, filtered TCP and UDP; close/open port through the helper grammar tests and the fake SSH server. I did not run a live scan in this increment |
| Tools page | REMOVED in Increment 6b | The sidebar item, the page and its Traceroute, Whois and tshark code and tests were deleted. Network Scan and its Nmap wrapper stay |
| Permissions change and undo via fixed SSH actions | PASS | `ssh`, `helper`, `console` PcAdmin block |
| Malware alert flow: quarantine, delete, isolate, release, no file sent | PASS | `agent`, `net` (harmless file matched by hash); **PASS (manual)** with EICAR on the VM, done by the admin |
| Isolation keeps the Console reachable and auto-reverts | PASS (rules), manual (firewall) | see S-13 |
| Heartbeat and Offline detection | PASS | see S-14 |
| Audit log: only the altered entry marked, deleted entries and truncation detected | PASS | Increment 5 block 1 edits a row in the real encrypted database and checks that exactly that row is flagged; the Audit Log page shows a green or red banner and writes its own `audit_verified` entry |
| Report after every action, PDF export, printing | PARTIAL | A report is created after every action in the spec's list (including reset, added in this block). PDF export: PASS (`ui`: valid PDF, exactly one page even for a large report). Printing: the print path is tested only with a PDF "printer"; **a real paper printer was not tried** |
| Database encrypted, files 0600, no shell strings | PASS | S-2, S-3, S-9 |
| Tests from SPEC section 15 pass | PASS, with one change | All areas are covered. "Integration: `fake_agent.py`" was replaced by the real Agent binary talking to the real Console server (`net`) |
| Documentation lists done, simulated and missing, and the limitations | PASS | `docs/LIMITATIONS.md` (items 1 to 40), this file, `README.md` |

## Increment 5 items

| Item | Result | Evidence |
|---|---|---|
| Audit Log page | PASS | table, search, action and date filters, Verify chain banner (OK, edited entry numbers, broken link, truncation, checkpoint altered), no edit or delete; `console` block 1 |
| Reports page and PDF | PASS | list with risk before and after, full document view, Export PDF (one page, audit entry reference, "Verify before export" line, footer with the Console name); `console` block 2 and `ui` |
| Settings | PASS | change password (current password, strength checklist, eye, re-keys the database, new backup codes), email, OTP mode, session timeout (idle sign-out tested with a fake clock), Reset organization; `console` block 3 and `ui` |
| Encrypted backup and restore | PASS | Argon2id + XChaCha20-Poly1305; wrong passphrase, flipped bytes anywhere, truncation and hostile headers are refused; a restore is staged and verified first (database opens, audit chain and checkpoint verify), the old data is archived, the audit chain still verifies afterwards; `console` block 4 |
| Gmail OTP mode | **NOT VERIFIED with real Gmail** | libcurl SMTP over TLS with certificate verification, app password in the encrypted database and never logged, "Send test email" shows the real error, Gmail mode can only be switched on after a test e-mail was accepted, a failed send never locks the admin out (backup codes). I have no Gmail account to test with. A closed local port gives a real error through libcurl (`console` block 5) |
| Hardening and final checks | PASS | this file; permissions and secrets-on-disk test; `noshell` and `names` scans; input length limits on every text field |
| Visible name check | PASS | the `names` test fails on any spelling of the product name without the w in the UI, reports, docs or README; internal identifiers (`cyberchowki-agent`, `cyberchowki-helper`, the `cyberchowki` account, paths, units, nftables tables) are untouched |

## Not built (known gaps against the spec)

- Light/dark theme, notification defaults, watched-folder defaults in Settings (SPEC 5.10): the Settings page contains only options that work.
- TOTP authenticator (optional extra in S-6).
- An automatic feed for the known-bad hash list (by design: lists change only when the admin presses a button; real Linux hashes need the admin's own abuse.ch Auth-Key).

## Increment 6a (NEXT_TASK_6)

| Item | Result | Evidence |
|---|---|---|
| Login: banner only in dev mode, plain Gmail failure, worker thread, retry, backup codes always work | PASS | `ui`: slow fake mailer runs on another thread while the event loop keeps ticking; failure shows one plain message with no technical text and no DEV banner; "Send a new code" retries; a backup code signs in after a failed send. `console`: fake SMTP server (success), closed port, unreachable host (connect timeout honoured), IPv6-only host name refused by the IPv4-only default and accepted when IPv6 is allowed |
| Gmail from this VM | NOT RELIABLE (environment) | Measured from the Admin VM: IPv6 name lookups time out, IPv4 to smtp.gmail.com sometimes stalls. The app now fails cleanly instead of confusingly (LIMITATIONS 41). Real Gmail delivery is still not verified by a test |
| Audit tamper demo and restore | PASS | `console`: tamper then verify flags exactly that row; every other row and the checkpoint logic untouched; restore then verify is OK and the original row is back bit for bit; restore without a backup, with a wrong password, with a forged backup row and a second simulation while one is active are all refused; truncation is still detected afterwards. `ui`: red banner naming the entry and exactly one red row, green banner after restore, buttons follow the state, no edit or delete buttons |
| Reports folder | PASS | `console`: folder created 0700 (a looser existing one is tightened), fallback to `~/Documents`, file names `CC-YYYY-NNNN.pdf`, names can never contain a path; `ui`: exported PDF has mode 0600; `reports/` is in `.gitignore`. The save dialog and the "Open folder" button were not clicked through by me |
| Group names on the login page only | PASS | `names` scan: the names exist in one header only; `ui`: they appear on the login dialog and once on the Developer page (closing paragraph), in no other label of the whole main window |
| Developer page | PASS | `ui`: constructs, timer runs only while visible and stops when hidden, only the digits 2603686 are drawn, reduced motion draws a still frame without a timer, all required text present, name spelled Chowki. Screenshot checked |

## Increment 6b (NEXT_TASK_6B)

| Item | Result | Evidence |
|---|---|---|
| 1. Tamper editor (every cell editable, multi-row, changed #) and restore | PASS | `console`: one cell of each column (time, actor, action, details, hash) edited, Verify flags exactly that entry and Restore returns the exact original; two rows at once; a changed # (also of the last entry) is reported and restored; no new round while a number is changed; a second round never overwrites a saved original; forged backup rows, wrong password and "no changes" are refused; truncation still detected. `ui`: the popup (all cells editable, edited cells marked, Cancel changes nothing, a bad number is refused), red banner naming the first entry and the count, red rows, restore. The popup was not clicked through by me |
| 2. Developer page team section and photo | PASS | `ui`: the `kTeam` table (names and roll numbers in the required order), closing line with full names, the login line unchanged, pixel checks of the styling, correlation with the real photo above 0.75, placeholder for a missing, broken or tiny file. Screenshot checked |
| 3. Sidebar order | PASS | `ui`: Developer, then Settings, directly above the profile block |
| 4. Tools page removed | PASS | page, sidebar item, traceroute/ping/whois/tshark code and tests deleted; Network Scan and the Nmap job builder kept and tested; docs updated |
| 5. Folder and file access per group | PASS in tests; **not run on a real PC** | helper (50 tests): shared grammar cases, traversal, symlinks (real files), deny-list, bad group/rwx, outside the roots, shell metacharacters, recursion and caps, undo, fallback without setfacl, a real `setfacl` round trip. `console`: model, preview text, grammar parity with the helper, strict reply parsing, history, undo, audit entries, reports, PC account. `ui`: the card with scripted helper answers (browse, select, preview, cancel, apply to all PCs one after the other with each PC's own account, undo, error stays visible). Manual check list: `docs/FOLDER_ACCESS.md` |

## Increment 7 (NEXT_TASK_7)

| Item | Result | Evidence |
|---|---|---|
| Step 1: known-bad file list | PASS in tests; **downloads not tested with a real key** | `console`: parsing (good, bad, duplicate, huge, binary junk, cap), store, built-in EICAR (hash checked against the real EICAR string), fake HTTP server (limits, Auth-Key header, error texts); `agent`: labelled chunked list, integrity, restart; `net` (real TLS, real Agent): chunked push, label in the alert, offline catch-up. Real ThreatFox/MalwareBazaar not reachable without a key; the open exports are gone (410) |
| False positive and repeated alerts | PASS | `agent`: own files excluded by exact SHA-256 (copies anywhere, older installed versions), same-name and one-byte-different files still reported, the built Agent executable contains none of 22 detection phrases, one alert per path+hash+identity (rescan, an hour later, acknowledged, restart, modified, recreated, quarantined); `console`: an open alert is not duplicated |
| Step 2: cross-check Agent against Nmap | PASS in tests; **not run against a real PC yet** | `console`: skipped cases (no Agent, offline, no report, stale: 301 s skipped, 300 s checked), unreported, local-only, IPv4/IPv6 duplicates, UDP open|filtered never a mismatch, flags and risk, audit entry, report with recommendation, stale clears flags, new scan, removal; `ui`: red badge, tooltip, status line, Risk page badge |
| Step 6: one-command Add PC | PASS in tests (real curl over real TLS); **not run on a separate PC** | `console` (1196): strict page parser, code alphabet/entropy/uniqueness, command under 80 chars (79 worst case), public-key pin equals the openssl value, every refusal (wrong code, reused script, expired, wrong source IP, tampered file, cancel, rate limit, bad input), nothing secret in the audit log; `net` (107): real curl with right/wrong/no pin and no-ALPN client, the displayed command run literally, the downloaded script run end to end as a dry run, host key pinned, real Agent enrols with the embedded token, token cannot be reused; `ui` (2020): dialog command, live ticks, done, cancel and Advanced |
| NEXT_TASK_9: listening column, hidden ports, Close port and stop program | PASS in tests; **not run on a real PC yet** | `agent`: stop_program validation, protected refusals (SSH, sshd, Agent, systemd, NetworkManager), unit vs process stop, restart detected, owner changed refused, a real child process found and stopped on the real Linux platform; `console`: every state (a to d plus mismatch, unknown, local only), filtered ports are not rows and are counted, folded counts, stale report, blocked ports survive rescans, risk score unchanged, audit entries, report and text print the same table; `ui`: 10 columns, buttons per state, disabled SSH button with reason, popup text, hidden line, legend |
| NEXT_TASK_10: no auto rescan, ufw and SSH, ufw rules on Close/Reopen, UDP listeners | PASS in tests; **not run on a real PC yet** | `ui`: close, reopen, failed close and stop start no scan, row and note and result line update; `helper` (fake ufw): v4+v6 removed, unrelated/SSH/protocol-less rules kept, Reopen restores with comment and source, restart in between, UDP, inactive/missing ufw, delete failure, rollback; `setupufw` (fake ufw): one rule, no duplicate, replaced on IP change, inactive never enabled, only own comment removed; `agent`: real UDP sockets (bound and connected) found and stopped; `console`: every UDP case, timeout message, ufw note in message and audit |
