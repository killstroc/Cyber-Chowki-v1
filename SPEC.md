# Cyber Chowki: Master Build Specification

**Audience:** an AI coding agent (or developer) who will build the real application.
**Owner:** a 4-member cyber security student team, Air University Islamabad (university project).
**Attached:** `cyber_chowki_ui_reference.html`, the interactive prototype of the admin interface. Open it in a browser and click through **every** page before writing code.
**Version 4:** aligned with the submitted project proposal (Cyber Chowki Proposal v1000). The **Console runs on a Kali Linux VM** and the **monitored user PCs are other Kali Linux VMs**. Where this document and the proposal differ, **the proposal wins**.

---

## 0. How to use this document (rules for the AI agent)

1. **Read this whole document and open the prototype first.** Then reply with a short summary of your understanding and **at most 8 questions**. For anything you do not ask about, use the defaults in section 2.
2. **Build one step at a time**, in the order of section 16. For each step give: complete files, the CMake changes, exact build and run commands, and tests.
3. **At the end of every step state clearly:** what is **done**, what is **simulated**, what is **missing**.
4. **Precedence:** this spec wins for *behaviour and security*. The prototype wins for *look and layout*.
5. The prototype is JavaScript with fake data. **Re-implement it in Qt/C++. Do not port the JS line by line**, and do not copy its known gaps (section 17).
6. **Defensive tool only.** Do not write malware, exploits, evasion, or anything offensive. Malware handling is detection (hashes, entropy, simple strings) plus an admin-approved response.
7. Code must be readable, commented and explainable. This is a student project and the team has to present it.
8. The tool may only scan or act on **registered private-IP machines owned by the team** (VMs or their own laptops).

---

## 1. Product summary

Cyber Chowki is a **C++ desktop cybersecurity monitoring and risk assessment system** for a small organization (1 to 10 monitored PCs).

- The **administrator** runs the **Console** (Qt desktop app) on the admin PC.
- A small **Agent** (background service) runs on each monitored **user PC**.
- The Console scans PCs (Nmap, TCP and UDP), scores risk, groups PCs by department, receives malware alerts from Agents, and lets the admin respond: close or open a port, change a permission or service setting, delete a flagged file, isolate a PC.
- Every admin action is written to a **tamper-evident audit log**, and a **formal report is generated automatically after every admin action**.
- Only the administrator uses the system. Users never log in to anything.

---

## 2. Decisions (aligned with the submitted proposal)

| Topic | Decision |
|---|---|
| Language | C++17 or newer |
| GUI | **Qt 6 Widgets** (Qt 6.5 or newer), built with **CMake** |
| Console (admin PC) | **Kali Linux VM** (Debian based, 64-bit, with a desktop). Qt 6 and all libraries come from `apt` |
| Monitored user PCs | **Kali Linux VMs** (Ubuntu or Debian also work). The demo needs **at least two** user VMs, for example one on the same laptop and one on a teammate's laptop. Windows user PCs are out of scope (future work) |
| Development model | **Incremental model, 5 increments** (section 16), each ending with integration testing |
| Password hashing | Salted **Argon2id** via libsodium (the proposal asks for a salted, slow algorithm) |
| Console to Agent | **TLS 1.3.** The Agent **pins the Console certificate** and holds a **per-device key** issued through a **one-time enrollment token**. JSON lines. The Agent connects out to the Console, which listens on one TLS port (default 8443) |
| Services, folder permissions and firewall (ports) | Checked and changed over **SSH** from the Console (libssh), using a **fixed list of validated commands** (section 7.7) |
| Malware and isolation | Done by the **Agent** (watching downloads, scanning, quarantine, delete, isolate) through its whitelisted commands (section 7.5) |
| Database | SQLite encrypted with **SQLCipher** (SQLCipher C API) |
| JSON | nlohmann/json |
| Email OTP | Gmail SMTP with an App Password (libcurl). Also a `dev` mode that prints the OTP to the terminal. **Build and test in `dev` mode first** |
| Agent implementation | One C++ code base using Qt Core and Network (no GUI), built on each Linux user PC with CMake and run as a `systemd` service. Keep OS-specific code behind a thin interface so a later port is possible |
| External tools on the admin PC | `nmap`, `tshark`, `traceroute`, `whois`, all from `apt`, launched only with `QProcess` and argument lists |
| Demo environment | Console VM and two or more user VMs on the same private network (all VMs on **Bridged** networking) |

---

## 3. Architecture

```
ADMIN PC (Kali Linux VM)                       USER PC (Kali VM) x N
┌──────────────────────────────┐              ┌──────────────────────────┐
│ Console (Qt 6 Widgets)       │  Nmap / ping │ any Linux user PC        │
│  UI: 10 pages                │ ───────────► │                          │
│  Auth: Argon2id, OTP, lockout│              │                          │
│  Scan manager (nmap)          │  SSH (libssh)│ sshd + helper            │
│  SSH client (libssh)         │ ───────────► │ (checks, changes,        │
│  Risk engine                 │              │  firewall ports)         │
│  Audit log (hash chain)      │              │                          │
│  Report generator            │  TLS 1.3     │ Agent (systemd service)  │
│  Agent server (TLS listener) │ ◄══════════► │ inotify watcher, scanner,│
│  SQLCipher database          │ (Agent dials │ quarantine, isolate      │
│  Self-signed server cert     │  out, stays  │ (nftables)               │
└──────────────────────────────┘  connected)  └──────────────────────────┘
 External tools on the admin PC: nmap, tshark, traceroute, whois
 Gmail SMTP (OTP, optional)
```

- The Console reaches a user PC in **three ways**: (1) the **TLS channel** to the Agent (alerts up, commands down), (2) **Nmap and ping probes**, (3) **SSH** for services, folder permissions and firewall settings.
- The Agent opens **no listening port**. The **Console** listens on one TLS port (default 8443) (allow it in the admin VM's firewall if one is enabled, limited to the private network).
- SSH needs `sshd` on each Linux user PC (port 22). Restrict it to the Console's IP with a firewall rule and a dedicated account (S-21 to S-24).

---

## 4. Security requirements (all mandatory)

| ID | Requirement |
|---|---|
| S-1 | Admin password stored only as an **Argon2id** hash (`crypto_pwhash_str`). Never plain text, never logged |
| S-2 | **Master key** = Argon2id(password, random salt). Derive from it with `crypto_kdf`: a **database key** (SQLCipher `PRAGMA key`) and an **HMAC key** (for the log checkpoint). The database cannot be opened without the password |
| S-3 | All data files (database, certificates, private keys, config) are created with mode **0600** inside a private directory (mode 0700), for example `~/.local/share/cyberchowki/` on the Console and `/var/lib/cyberchowki-agent/` (root only) on user PCs |
| S-4 | **OTP:** 6 digits, 5-minute expiry, single use, generated with a CSPRNG. Keep only the **hash** and keep it **in memory only**, never on disk |
| S-5 | **Lockout:** 3 wrong passwords lock the account for 5 minutes. Persist the failure count and lock-until time in a small HMAC-protected state file so a restart does not reset it |
| S-6 | **Backup / recovery codes:** at setup generate 8 one-time codes of 20 characters (about 100 bits; shown once, stored hashed; NEXT_TASK_16: each also wraps a copy of the database key in `recovery.wraps`, see `docs/RECOVERY.md`, which makes "Forgot password" possible). A backup code can replace the email OTP so the admin is not locked out if email or internet is down. Optional extra: TOTP (authenticator app) |
| S-7 | **Reset organization** requires the admin password **and** a fresh OTP (or backup code) **and** retyping the company name. It wipes users, scans, alerts and reports, **keeps the audit log**, and appends a "reset" entry (wiping the log would defeat tamper evidence) |
| S-8 | **Tamper evidence** for the audit log goes beyond the hash chain: store a **checkpoint** (entry count and last hash, authenticated with HMAC) in a separate file. Verify must detect deleted or truncated entries (see section 9) |
| S-9 | **Never build shell strings.** Never call `system()` or `popen()`. Launch tools with `QProcess::start(program, QStringList args)`. Validate every IP and argument first |
| S-10 | **Private IPs only:** 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16. Refuse public, loopback, link-local and multicast addresses. Refuse duplicates. Enforce the 10-user maximum |
| S-11 | **Identify PCs by device ID, not by IP.** The device ID is created at enrollment. DHCP can change a PC's IP, so before any isolate, close-port or other action the Console confirms that the connected Agent's device ID matches the selected user. An Agent's `hello` updates the stored IP. Never act on a PC based only on an IP |
| S-12 | **Agent commands and SSH actions are whitelist-only** with validated arguments (sections 7.5 and 7.7). Anything else is rejected and logged |
| S-13 | **Isolation must never lock the admin out.** The isolation firewall rules always allow the Console's IP and TLS port, loopback, and established connections. Isolation also auto-reverts (see 7.5) |
| S-14 | **Agent liveness:** heartbeat every 30 s. If none arrives for 90 s the Console marks the PC **Offline** and raises an alert. The service restarts automatically (`systemd` `Restart=always`), and Agent files are writable only by root |
| S-15 | **TLS 1.3 with a pinned Console certificate and a per-device key** (section 7.2). Reject everything else |
| S-16 | **Enrollment tokens:** 32 random bytes, stored hashed, expire in 15 minutes, single use. The token is exchanged for the per-device key |
| S-17 | **The Agent never sends file contents** to the Console, only metadata (path, hash, size, type, entropy, reason) |
| S-18 | Secrets (Gmail App Password, SSH private keys, device keys, TLS key) are stored encrypted inside the SQLCipher database or in 0600 files. Never in source code or logs |
| S-19 | Every admin action asks for **confirmation** before it changes anything on a user PC |
| S-20 | Remember the **previous value** of every change so it can be rolled back, and log it |
| S-21 | **SSH credentials:** a dedicated low-privilege account `cyberchowki` on each user PC, **key-based login only**, one key pair per PC. Private keys are stored encrypted in the SQLCipher database (or in passphrase-protected 0600 files) and unlocked only after the admin logs in. No SSH passwords are stored |
| S-22 | **SSH host keys are pinned** when a PC is registered. Refuse the connection on a mismatch (this also catches a DHCP address swap) |
| S-23 | **No free-form SSH commands.** The Console sends one fixed action string (section 7.7). The user PC runs it through a **forced-command helper** that parses a strict grammar and rejects everything else |
| S-24 | **Least privilege on user PCs:** a `sudoers` rule that allows only the helper, an `authorized_keys` forced command with no PTY and no forwarding, and port 22 allowed only from the Console's IP (nftables or ufw) |
| S-25 | **Per-device key authentication** of every Agent connection and command (HMAC, section 7.2), with replay protection |

---

## 5. Functional requirements

### 5.1 First-run setup
- Wizard fields: company name, maximum users (1 to 10), admin username, admin email, password, confirm password.
- **Live password-strength checker:** minimum 10 characters, lowercase, uppercase, number, symbol, must not contain the username, must not contain common words (ship a small built-in list). Show each rule as a checklist that turns green.
- At the end show the backup codes once.

### 5.2 Login with MFA
Password, then OTP (or a backup code). "Forgot password?": admin name or e-mail, e-mailed code, ONE recovery code, then a new password (see `docs/RECOVERY.md`). New passwords: 12+ characters, upper, lower, number, symbol, no spaces. 3 wrong passwords lock the account for 5 minutes. Show the remaining lock time. `dev` mode prints the OTP to the terminal and shows a "DEV MODE" banner.

### 5.3 Users and groups
- Register a user: name, **private IP**, group (Finance, HR, IT or custom). Edit name, IP and group. Remove a user.
- Removing a user **deletes all related data** (ports, findings, alerts, tokens, changes).
- Registering a user creates a **pending** PC and an enrollment token (shown with the Console certificate fingerprint and the enroll command, see 7.3).
- Status values: Pending, Online, Offline, Isolated.

### 5.4 Network scan
- Pick a PC, run Nmap: ping first, then TCP SYN and UDP scans. Parse the XML (`-oX -`) with `QXmlStreamReader`.
- Suggested arguments (always as a list): `-sS -sU -Pn -T4 --max-retries 1 --top-ports 100 -oX - <ip>`. UDP scanning is slow, so show progress and allow cancel.
- Each port has: protocol, number, service, state (open, closed, filtered), severity (High, Medium, Low) from a built-in service-to-severity table, and a short description and fix recommendation.
- Nmap's SYN and UDP scans need raw-socket privilege. Document one of: `sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f $(which nmap))`, or running a small privileged helper.
- **Close port / Open port** buttons run the fixed `close_port` / `open_port` actions **over SSH** (section 7.7), always with a confirmation dialog. A host firewall (ufw or nftables) on the Linux PC can hide ports or block ping, so show the result as "what is visible from the network" and cross-check with the Agent `report` where available.

### 5.5 Tools page
Four cards: **Nmap, Traceroute, Whois, Wireshark (`tshark`)**. Each card has a one-line purpose, a Run button for the selected PC, a **one-line plain-language result** and the raw output.
- Traceroute: `traceroute -n -m 15 <ip>`. Parse the output into hops and show a plain summary.
- Whois: private addresses have no public record, so show a built-in "private address" message and do not call the network.
- tshark: `tshark -i <iface> -a duration:5 -f "host <ip>" -c 200`. Document the capture-permission setup (the `wireshark` group, section 13).

### 5.6 Risk scoring
See section 8.

### 5.7 Permissions page
Table of findings per PC (item, current setting, status, action). **Change** runs a fixed, validated **SSH** action (section 7.7), **Undo** rolls back to the stored previous value. Always confirm and log.

### 5.8 Malware detection and response
See section 7.6. Alert cards show user, path, SHA-256, entropy, reason, status. Buttons: **Delete file** (Agent quarantines first, permanent delete is a separate step), **Isolate user**, **Release**.

### 5.9 Audit log and reports
See sections 9 and 10.

### 5.10 Settings
Theme (light and dark), Reset organization (S-7), OTP mode and Gmail settings, backup codes, **encrypted backup/export** of the database and certificates, notification and watched-folder defaults.

---

## 6. UI specification

Follow `cyber_chowki_ui_reference.html` for layout, colours, motion and copy. Build it with Qt Widgets, custom `QPainter` widgets, and a QSS theme.

**Shell:** left sidebar with groups **GENERAL** (Overview, Risk Analysis, Users & Groups, Network Scan), **TOOLS & RESOURCES** (Tools, Permissions, Malware Detection), **SETTINGS** (Audit Log, Reports, Settings). Sidebar bottom: dark-mode switch, admin profile, Sign out. Top bar: page search (jumps to a page), Alerts button with an active-alert count that opens a slide-in alerts panel from the right. One separate page per module, never combined.

**Look:** dark teal "glass" panels, gold and cyan accents, big numbers, soft glow, subtle animation. Light theme also required. Network Scan and Overview map areas stay dark in both themes.

| Page | What it shows (see prototype) |
|---|---|
| **Overview** | Hero banner, four stat cards (Monitored users, Agents online, Open ports, Active malware alerts), a **Network Map**, Active alerts list, Recent activity. The map has a **rotating 3D globe** (orthographic projection drawn with `QPainter`, land as dots, HQ marker, arcs to each PC's site, drag to rotate, double-click to zoom in 3 levels, hovering a PC highlights its arc) and a **tree**: Admin node (shield, agents online count) → department cards (PC count, click to select) → PC cards (name, IP, site, status colour). Links show a "TLS 1.3" chip and animated flow. An isolated PC has a red dashed link. Clicking a PC opens Network Scan with that PC selected. Each user has an optional `site` (default HQ). No risk numbers on this page |
| **Risk Analysis** | "Glass dashboard": **Risk Activity** live line chart of the organization score (history from `risk_history`, a "safe level 30" line, "above safe level" cue), **Top Risk Factors** (top 5 with severity chips and points), **Risk Breakdown** donut (open ports, malware, permissions), **Live Now** table (user, group, risk bar, ports, alerts, level, expandable breakdown), sort toggle |
| **Users & Groups** | Cards grouped by department with initials avatar, group average risk, filters (group, status, risk level, clear filters), **Add user** and **Edit user** modal (name, IP, group with suggestions, Enter to save, Esc to close), validation messages, "No users in this group yet" empty state |
| **Network Scan** | Target picker (dropdown **or** typed registered name or IP). Centre **arc-reactor circle** showing the target. **Click the circle to scan** (rings spin faster, radar sweep, status line steps through resolving, TCP SYN scan, UDP scan, fingerprinting, parsing XML). Results branch out: **TCP on the left (cyan), UDP on the right (gold)**. Open ports have glowing, flowing branches and a severity chip, closed ports are dim and dashed. Show up to 8 nodes per side (all open ports first, then closed ports that were probed). **Hover** a port for a tooltip: service, state, severity, banner, risk points added, recommended fix. **Click** an open port to confirm **Close port**, click an admin-closed port to **Reopen** |
| **Tools** | Target selector, four tool cards (section 5.5) |
| **Permissions** | Findings table with status chips and Change / Undo |
| **Malware Detection** | Alert cards with Delete file, Isolate user, Release. The privacy note: "The Agent sends metadata only" |
| **Audit Log** | Chain table (#, time, action, previous hash, entry hash), **Verify chain**, red row for each altered entry, result banner naming the entry number. Include a **Simulate tampering** button for demos in dev mode only |
| **Reports** | Dropdown of reports (newest first), official-document view, Print and Export PDF |
| **Settings** | Section 5.10 |

All state-changing actions: confirmation dialog, toast on success, audit entry, new report.

---

## 7. Agent and SSH specification

### 7.1 Runtime (Linux user PCs)

The Agent is one C++ code base built on the Linux user PC. Keep OS-specific code (file watching, firewall, paths) behind a thin `IPlatform` interface with one Linux implementation, so another OS can be added later.

| Function | Linux implementation |
|---|---|
| Run as | `systemd` service (`Restart=always`, `RestartSec=3`) |
| Config and state | `/etc/cyberchowki-agent/agent.conf` (0600), `/var/lib/cyberchowki-agent/` |
| Folder watching | `inotify` |
| Default watched folders | `~/Downloads`, `~/Desktop`, `~/Documents`, `/tmp`, `/media`, `/run/media` |
| Quarantine folder | `/var/lib/cyberchowki-agent/quarantine` (root, 0700) |
| Isolation firewall | `nftables` table `inet cyberchowki` |
| Log | `/var/log/cyberchowki-agent.log` |

The Agent runs as root, because firewall changes and quarantine need it. The command whitelist is what limits the risk. It reconnects with exponential backoff (1 s up to 60 s).

### 7.2 Identity and TLS (pinned certificate and per-device key)
1. At setup the Console creates a **self-signed server certificate** and key (stored per S-3).
2. The Agent connects with **TLS 1.3 only** and **pins the Console certificate fingerprint** that was given at enrollment. A different certificate is refused.
3. At enrollment the Console issues the Agent a random 256-bit **device key** bound to a **device ID** (UUID). The Agent stores it in a root-only file. The Console stores it encrypted in the database.
4. After the TLS handshake every connection is authenticated again: the Console sends a random **nonce**, the Agent answers with `HMAC-SHA256(device key, nonce || device ID)` inside its `hello`. The key itself is never sent.
5. Every Console command carries `id`, `ts` and a `mac` = HMAC-SHA256(device key, id || ts || cmd || args). The Agent rejects a wrong `mac`, a stale `ts` (more than 60 s) or a reused `id`. A forged message therefore fails even if the TLS layer were bypassed.

### 7.3 Enrollment flow
1. The admin adds a user in the Console. The Console shows a one-time **token** (32 random bytes, 15 minutes, single use), the **certificate fingerprint**, the **Console address and port**, and a freshly generated **SSH public key for this PC** (ed25519, the private key stays in the Console database).
2. On the Linux user PC run the setup script with those values: `sudo ./setup-user-pc.sh --console 192.168.1.2:8443 --token <TOKEN> --cert-fingerprint <SHA256> --ssh-pubkey "<KEY>"`. The script:
   - installs and enables `openssh-server` and `nftables`,
   - creates the low-privilege account `cyberchowki` and installs the Console's public key with a forced command (7.7),
   - installs the helper script and a `sudoers` rule that allows only the helper,
   - allows SSH (port 22) only from the Console's IP,
   - installs and enrolls the Agent and starts it as a `systemd` service.
3. The Agent connects, checks the fingerprint, presents the token, receives its device ID and device key, and the token is burned.
4. The Console shows the PC's SSH **host key fingerprint** and the admin confirms it once. The Console stores it (S-22).
5. The PC appears **Online**.

### 7.4 Protocol
Newline-delimited JSON over TLS. Maximum line length 1 MiB. Every message carries `"v":1`.

```json
// Console -> Agent (right after the TLS handshake)
{"v":1,"type":"challenge","nonce":"9f1c..."}
// Agent -> Console
{"v":1,"type":"hello","device":"3f2a...","os":"ubuntu24.04","host":"pc-sara","ip":"192.168.1.12","agent":"1.0.0","mac":"c41e..."}
{"v":1,"type":"heartbeat","device":"3f2a...","ts":1764763200}
{"v":1,"type":"malware_alert","device":"3f2a...","path":"/home/sara/Downloads/invoice.exe","sha256":"ab12...","size":412000,"filetype":"PE","entropy":7.8,"reason":"hash match"}
// Console -> Agent
{"v":1,"id":91,"ts":1764763210,"cmd":"quarantine_file","args":{"path":"/home/sara/Downloads/invoice.exe"},"mac":"7ab0..."}
{"v":1,"id":92,"ts":1764763215,"cmd":"isolate","args":{"revert_after_s":900},"mac":"11de..."}
// Agent -> Console
{"v":1,"id":91,"ok":true,"detail":"file quarantined","quarantine_id":"q-0003"}
{"v":1,"id":92,"ok":false,"error":"console address missing"}
```

### 7.5 Agent command whitelist

| Command | Arguments and validation | Action | Reply includes |
|---|---|---|---|
| `report` | none | Listening sockets and basic status (used to cross-check Nmap, which a host firewall can mislead) | JSON snapshot |
| `quarantine_file` | `path`: canonical path (resolve symlinks), regular file, inside watched folders | Move to the quarantine folder, remove execute bits, record original path and hash | `quarantine_id` |
| `delete_file` | `quarantine_id` that exists | Permanently delete the quarantined copy (the admin's second step) | ok |
| `restore_file` | `quarantine_id` | Move back to the original path (undo) | ok |
| `isolate` | `revert_after_s` 60 to 3600 (default 900) | `nftables` rules that allow only: loopback, established connections, and the **Console IP and TLS port** | `change_id` |
| `unisolate` | none | Remove the isolation rules | ok |
| `keep_isolated` | none | Console sends it periodically. If none arrives within `revert_after_s`, the Agent lifts isolation (fail-open so a PC is never locked forever) | ok |
| `scan_folder` | `path` in the allow-list | Hash files and compare with the known-bad list | matches |
| `update_hashlist` | list of 64-hex SHA-256 strings | Replace the known-bad list | ok |
| `update_config` | `watched_dirs` from the allow-list | Apply watcher folders | ok |

Rules: no shell, no arbitrary commands, canonicalize all paths, log every command locally, reply to every command, validate again on the Agent even though the Console validated first.

### 7.6 Malware detection flow
1. `inotify` watchers on the configured folders. Wait until the file has finished writing (`IN_CLOSE_WRITE`, or file size unchanged for 2 s).
2. Scan: SHA-256 against the known-bad list pushed from the Console, file type versus extension mismatch, **entropy** (a hint only), a small set of suspicious string and script rules.
3. If suspicious, send a `malware_alert` with metadata only.
4. The Console shows the alert. The admin chooses **Delete file** (quarantine first, permanent delete is a separate step) and/or **Isolate user**, then **Release**. Everything is logged and reported.
5. Be honest in the docs: this is hash and heuristic detection only and cannot replace antivirus. In-memory scripts are not seen.
6. **Testing note:** use the standard EICAR test string or a harmless file of your own **on the user VM only**, never on the Console VM.

### 7.7 SSH checks and changes (fixed command list)

**Console side:** an `SshClient` class using **libssh** (`libssh-dev`). It connects to the PC's IP, **verifies the stored host key** (refuse on mismatch), authenticates with the per-PC private key, runs **one** fixed action string of the form `action arg1 arg2`, reads the JSON reply, and closes the session. It has a timeout and runs in a worker thread. The Console never sends free-form commands.

**User PC side:** a **forced-command helper** receives only that action string and parses it against a strict grammar (letters, digits and a few safe characters; everything else is rejected).
- `authorized_keys` entry: `command="/usr/local/bin/cyberchowki-helper",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding ssh-ed25519 AAAA...`.
- The helper runs privileged actions through a `sudoers` rule that allows only the helper.

| Action | Arguments and validation | Implementation |
|---|---|---|
| `list_findings` | none | Allow-listed services (`systemctl is-active`), sshd options, folder permissions for allow-listed paths, firewall status, local accounts |
| `close_port` / `open_port` | `port` 1 to 65535, `proto` tcp or udp. Refuse port 22 and the Agent's Console port | Rule in the helper's own nftables table |
| `stop_service` / `start_service` | `name` from an allow-list (`telnet.socket`, `vsftpd`, `smbd`, `nmbd`) | `systemctl` through argument lists |
| `set_sshd_option` | `key` in {PermitRootLogin, PasswordAuthentication, X11Forwarding}, `value` in {yes, no} | Drop-in file in `/etc/ssh/sshd_config.d/`, `sshd -t`, reload only if valid |
| `set_path_perm` | `path` under allow-listed folders, `group` that exists, `mode` from a fixed set | `chown` / `chmod` through system calls |
| `rollback` | `change_id` | Restore the stored previous value |

The helper saves the **previous value** of every change in a root-only file and returns it, so the Console can show **Undo**. Each reply is JSON: `{"ok":true,"change_id":"c-0007","previous":"..."}`.

---

## 8. Risk engine

- Port weights for each **open** port (TCP and UDP): High = 25, Medium = 10, Low = 3.
- Each **unresolved malware alert** on that PC: +15.
- Each permission finding on that PC: risky = +8, warning = +3, fixed = 0.
- **User risk** = sum, capped at 100. Levels: **60 and above High**, **30 to 59 Medium**, **below 30 Low**.
- **Group risk** = average of its users' risk. **Organization risk** = average of all users.
- Safe level on the Risk Analysis chart: 30.
- Closing a port, fixing a permission, or deleting a flagged file must lower the score. Store the organization score in `risk_history` after each action and periodically.
- **Risk factors** (for Top Risk Factors and the breakdown): aggregate points by open service (for example "TELNET 23"), by "Malware files", and by permission item.

---

## 9. Audit log

- `hash_i = SHA-256(prev_hash || 0x1F || timestamp || 0x1F || actor || 0x1F || action || 0x1F || details)`. The first entry uses 64 zeros as the previous hash. The `0x1F` separators avoid ambiguity.
- **Verify** recomputes each entry from the **stored** previous hash, so **only the edited entry** fails its hash check and is marked red. Entries after it still verify.
- Verify also reports separate findings:
  - **Link broken at #n:** an entry's `prev_hash` does not equal the previous entry's stored hash (a deleted or reordered entry).
  - **Log truncated:** entry count or last hash does not match the HMAC-protected **checkpoint** file.
- Update the checkpoint after every append. The result banner names the entry numbers.

---

## 10. Reports

A report is created **after every admin action** (add, edit or remove a user, scan, tool run, close or open port, permission change or rollback, delete file, isolate or release, reset), with a snapshot of the system at that moment.

Layout (official document style):
1. Header: "Cyber Chowki Security Report", "Confidential - Internal use only"
2. Details table: report number (`CC-YYYY-0001`), date and time, prepared by, triggering action, audit log reference (entry number and hash)
3. Executive summary (one paragraph: organization risk, counts)
4. Group risk table
5. Monitored users table
6. Open port exposure table
7. Malware detections table
8. Permission findings table
9. Recommendations (generated from the findings)
10. Signature and date lines

Store the JSON snapshot in SQLite. Render with `QTextDocument` and export PDF with `QPrinter`. Printing must work too.

---

## 11. Data model (SQLCipher)

```sql
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE org(id INTEGER PRIMARY KEY CHECK(id=1), name TEXT NOT NULL, max_users INTEGER NOT NULL CHECK(max_users BETWEEN 1 AND 10));
CREATE TABLE admin(id INTEGER PRIMARY KEY CHECK(id=1), username TEXT NOT NULL, email TEXT NOT NULL, pw_hash TEXT NOT NULL);
CREATE TABLE backup_codes(id INTEGER PRIMARY KEY, code_hash TEXT NOT NULL, used_at TEXT);
CREATE TABLE users(id INTEGER PRIMARY KEY, device_id TEXT UNIQUE, name TEXT NOT NULL, ip TEXT NOT NULL UNIQUE,
  grp TEXT NOT NULL, site TEXT DEFAULT 'HQ', status TEXT NOT NULL DEFAULT 'pending',
  isolated INTEGER NOT NULL DEFAULT 0, last_seen TEXT, created_at TEXT NOT NULL);
CREATE TABLE enrollment_tokens(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT);
CREATE TABLE ports(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  proto TEXT NOT NULL, port INTEGER NOT NULL, service TEXT, severity TEXT NOT NULL, state TEXT NOT NULL,
  banner TEXT, admin_closed INTEGER NOT NULL DEFAULT 0, seen_at TEXT NOT NULL, UNIQUE(user_id, proto, port));
CREATE TABLE perm_findings(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  item TEXT NOT NULL, current TEXT NOT NULL, fix_label TEXT, fixed_value TEXT, previous_value TEXT,
  status TEXT NOT NULL);                     -- bad | warn | ok
CREATE TABLE alerts(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  path TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER, filetype TEXT, entropy REAL, reason TEXT,
  status TEXT NOT NULL DEFAULT 'active', quarantine_id TEXT, created_at TEXT NOT NULL);
CREATE TABLE changes(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  change_id TEXT NOT NULL, kind TEXT NOT NULL, key TEXT, previous_value TEXT, new_value TEXT,
  ts TEXT NOT NULL, rolled_back INTEGER NOT NULL DEFAULT 0);
CREATE TABLE known_bad_hashes(sha256 TEXT PRIMARY KEY, label TEXT);
CREATE TABLE risk_history(id INTEGER PRIMARY KEY, ts TEXT NOT NULL, org_score REAL NOT NULL);
CREATE TABLE audit(id INTEGER PRIMARY KEY, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  details TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE reports(id INTEGER PRIMARY KEY, number TEXT NOT NULL UNIQUE, ts TEXT NOT NULL, trigger_action TEXT NOT NULL,
  audit_ref TEXT NOT NULL, json_snapshot TEXT NOT NULL);
CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT);
```
Enable `PRAGMA foreign_keys=ON`. Removing a user must cascade to all of its rows.

---

## 12. Code structure

```
cyberchowki/
├─ CMakeLists.txt
├─ common/            protocol (messages, JSON, HMAC), validation (IP, ports, paths, SSH action grammar), crypto helpers
├─ console/
│   ├─ core/          db, auth, otp, risk_engine, audit_log, report_generator, scan_parser, cert
│   ├─ net/           agent_server (TLS listener), agent_session, command_dispatcher
│   ├─ ssh/           ssh_client (libssh), host_keys, action_catalog
│   ├─ tools/         tool_runner (QProcess wrappers: nmap, traceroute, whois, tshark)
│   └─ ui/            main_window, sidebar, pages/*, widgets/ (globe, reactor, charts), theme.qss
├─ agent/
│   ├─ core/          main, connection, enroll, scanner, executor
│   └─ platform/      iplatform.h, linux/ (inotify, nftables, systemd)
├─ userpc/            setup-user-pc.sh, cyberchowki-helper (Linux)
├─ tests/             unit and integration tests
├─ tools/             fake_agent.py (test client), demo seed script
└─ docs/              README, architecture, user guide, limitations
```
UI classes must not contain business logic. Keep risk, audit, validation and protocol in testable non-GUI classes.

---

## 13. Dependencies and build

### Console VM (Kali Linux): the Console
```bash
sudo apt update && sudo apt full-upgrade -y
sudo apt install -y build-essential cmake ninja-build pkg-config git gdb \
  qt6-base-dev qt6-base-dev-tools qt6-svg-dev libqt6svg6 libgl1-mesa-dev libxkbcommon-dev libxcb-cursor0 \
  libssl-dev libsodium-dev libsqlcipher-dev libssh-dev nlohmann-json3-dev libcurl4-openssl-dev \
  libgtest-dev nmap tshark traceroute whois openssh-client python3 sqlcipher
```
Package names can differ slightly between Kali releases. Check with `apt search <name>` if one is not found.
After installing: run `sudo dpkg-reconfigure wireshark-common` (answer Yes) and `sudo usermod -aG wireshark $USER` (log out and in) so `tshark` works without root. Give Nmap raw-socket rights with `sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f $(which nmap))`. Test with `nmap --version`, `tshark -D`, `traceroute -V`.
The VM needs a desktop session, at least 4 GB RAM and 3D acceleration enabled for the animated UI.

### User VMs (Kali Linux): the Agent and SSH
```bash
sudo apt update
sudo apt install -y build-essential cmake ninja-build pkg-config git \
  qt6-base-dev libssl-dev nlohmann-json3-dev nftables openssh-server
```
The Agent needs only Qt Core and Network, OpenSSL and nlohmann/json. `setup-user-pc.sh` (section 7.3) configures SSH, the helper and the service.

### CMake
C++17 or newer. Targets: `common` (static library), `cyberchowki-console` (`find_package(Qt6 REQUIRED COMPONENTS Core Widgets Network PrintSupport Svg)`), `cyberchowki-agent` (Qt Core and Network only), and `tests`. Use direct SQLCipher C API calls (`sqlite3_key`), because Qt's SQLite plugin does not use SQLCipher. Use Qt Test or GoogleTest for tests.

---

## 14. Handling external tools

- Validate the target first: private IP, registered PC. Then `QProcess::start("nmap", {...})`. Never `sh -c`.
- Set timeouts and a cancel button. Parse output only through structured formats (Nmap XML).
- Show raw output as plain text (escaped). Never interpret tool output as markup.
- Log each run in the audit log.

---

## 15. Testing requirements

| Area | Tests |
|---|---|
| Password checker | each rule, username inside password, common words |
| IP validation | private ranges accepted; public, loopback, link-local, malformed, and `192.168.1.256` rejected; duplicates; user limit |
| Argon2id and lockout | wrong passwords, lock for 5 min, persistence across restart |
| OTP | expiry, single use, in-memory only |
| Audit log | append, verify clean, edit one entry (only that entry flagged), delete a middle entry (link broken), truncate the tail (checkpoint mismatch) |
| Risk engine | exact formula, caps, group and org averages, scores drop after fixes |
| Nmap parser | sample XML with open, closed, filtered TCP and UDP ports |
| Protocol and whitelist | every command with valid and invalid arguments, unknown command, replayed id, stale timestamp, path traversal (`../`, symlink out) |
| Injection | targets such as `192.168.1.5; rm -rf /`, `$(id)`, backticks must be rejected before any process starts |
| Cascade delete | removing a user leaves no related rows |
| Integration | `fake_agent.py` enrolls, sends heartbeat, sends an alert, answers commands |
| SSH | host-key mismatch is refused; action strings with `;`, `&`, `$(`, backticks or spaces in arguments are rejected by the helper grammar; every change returns a `change_id` and `rollback` restores it; `list_findings` output parses correctly |

---

## 16. Build plan: Incremental model (5 increments, each ends with integration testing)

Each increment adds working modules to the previous one. The Console is built and tested on the Kali Console VM, the Agent and helper on the Kali user VMs. Always add the audit-log **append** function and the report **snapshot** in Increment 2, so every later action is logged and reported from the start.

| Increment | Deliverables | Acceptance |
|---|---|---|
| **1** | CMake skeleton, Qt main window with the sidebar and theme, SQLCipher database, setup wizard, password-strength checker, Argon2id, login, lockout, email OTP (`dev` mode), backup codes, Reset Organization | S-1 to S-7 pass their tests. An encrypted database is created and survives a restart. Pages switch |
| **2** | Users and Groups (private-IP validation, cascade delete, enrollment token display), Nmap scan (TCP and UDP) with XML parsing and severity, Tools page, user and group risk scores, Overview and Risk Analysis pages, audit-log append and report snapshot | Validation and cascade tests pass. A real scan of two Linux user PCs shows open and closed ports. Risk matches section 8 |
| **3** | SSH checks and changes (section 7.7): `list_findings`, services, folder permissions, `close_port` / `open_port`, rollback, Permissions page, `setup-user-pc.sh` | Each change is confirmed, logged and reversible on both Linux PCs. A host-key mismatch is refused. Injection tests pass |
| **4** | Agent: enrollment, TLS with pinned certificate and device key, heartbeat, `inotify` watcher, scanner, `malware_alert`, quarantine, delete file, isolate and release, Malware Detection page | The demo flow in section 18 works end to end. Offline detection works. The Console stays reachable during isolation |
| **5** | Complete hash-chained audit log (Verify, checkpoint), automatic reports and PDF export, encrypted backup/export, Gmail OTP mode, hardening, final integration, tests, documentation, demo | Section 9 tests pass. Appendix B checklist passes |

**If time runs short:** reduce Increment 4 first. Scanning, Tools, risk scoring and SSH checks and changes (Increments 1 to 3) already give a working product without the Agent. Say clearly in the documentation what the Agent covers.

---

## 17. Things in the prototype not to copy

- The prototype is **simulated**: sample data, fake tool output, fake scan, nothing saved.
- It has no login, setup wizard, password checker, TLS, database or Agent.
- Sign out, print and some buttons are placeholders.
- The sample geography (each user mapped to a world city) is demo decoration. In the real app each user has an optional `site` field.
- Risk must use the exact formula in section 8, computed from real data.
- Where the prototype says a change "sends a whitelisted command", in the real app permission and port changes run as fixed SSH actions (section 7.7), while file and isolation actions go through the Agent (section 7.5).

---

## 18. Demo plan

1. The Console runs on the **Kali admin VM**. The demo has **two Kali user VMs** (one on the same laptop, one on a teammate's laptop) on the same private network with **Bridged** networking and static or reserved addresses.
2. Add both users in the Console. Run `setup-user-pc.sh` on each Linux PC, confirm the SSH host keys, and see both **Online**.
3. Scan both PCs: open and closed TCP and UDP ports appear. Start a test listener on a Linux PC first, so there is something to find.
4. Close a risky port over SSH and watch the risk drop. Change a risky setting and **Undo** it.
5. On each Linux PC download a harmless test file whose hash is in the known-bad list. The alert appears. Delete it (quarantine first) and isolate the PC. Release it.
6. Open the Audit Log, tamper with one entry, Verify, see only that entry flagged.
7. Open Reports and export a PDF.

---

## 19. Known limitations (write these in the docs, do not hide them)

- Hash and heuristic detection only, not antivirus. Changing one byte defeats a hash match. Packed files raise entropy and legitimate installers can trigger it.
- The Agent cannot stop a local root user from stopping it. It can only be detected as **Offline**.
- In-memory scripts and unwatched folders are not seen.
- The Admin PC is a single point of failure, mitigated only by encrypted backup/export.
- The Console's TLS key, the SSH private keys and the database key protect everything; if the admin PC is fully compromised while unlocked, the system is compromised.
- Isolation fails open after the revert timeout so a PC is never locked forever.
- Email OTP needs internet. Backup codes (and optional TOTP) cover that case.
- SSH keys live on the admin PC. They are encrypted and unlocked only after login, but a fully compromised unlocked Console could use them. Each PC uses its own key and a restricted helper to limit the damage.
- User PCs need `sshd` (port 22), so they are **not** fully closed. Restrict it to the Console's IP.
- VM networking: both VMs must be Bridged and able to reach each other. Some Wi-Fi networks block device-to-device traffic, so use a hotspot or private router for the demo.
- Only **Linux user PCs** are supported (Kali, Debian, Ubuntu). Windows user PCs are future work.

---

## Appendix A: sample data used by the prototype

Users: Ali Khan 192.168.1.11 Finance; Sara Ahmed 192.168.1.12 HR; Usman Tariq 192.168.1.21 IT; Hina Raza 192.168.1.13 Finance; Bilal Shah 192.168.1.22 IT.

Open ports: Ali: telnet 23 (H), smb 445 (M), http 80 (L), netbios-ns 137/udp (M). Sara: ssh 22 (L), rdp 3389 (H), snmp 161/udp (M). Usman: ftp 21 (M), ssh 22 (L), tftp 69/udp (H). Hina: smb 445 (M), msrpc 135 (M), ntp 123/udp (L). Bilal: ssh 22 (L), http-alt 8080 (L), dns 53/udp (L).

Permission findings: Ali, Telnet service (risky); Ali, /srv/finance world-readable (risky); Sara, sshd PermitRootLogin yes (risky); Usman, FTP service running (warning); Hina, Samba guest access enabled (warning).

Malware alerts: Ali, `/home/ali/Downloads/invoice.exe`, hash match; Hina, `/home/hina/Downloads/update_tool.bin`, high entropy and suspicious strings.

Expected starting scores with the section 8 formula: Ali 79, Sara 46, Usman 41, Hina 41, Bilal 9.

Provide a **"Load demo data"** option (dev mode only) that seeds this data so the UI can be tested without VMs.

---

## Appendix B: final acceptance checklist

- [ ] First-run setup with live password checker and backup codes
- [ ] Login: Argon2id, OTP (`dev` and `gmail`), 3-strikes lockout persists across restart
- [ ] Reset organization needs password + OTP/backup code + company name
- [ ] Users: private IP only, no duplicates, max 10, cascade delete, device-ID identity
- [ ] Real Nmap TCP and UDP scan with XML parsing, severity, tooltips, close/open port via SSH
- [ ] Tools page with plain result plus raw output
- [ ] Permissions change and undo via fixed SSH actions, with confirmation and logging
- [ ] Malware alert flow with quarantine, delete, isolate, release, never sending the file
- [ ] Isolation keeps the Console reachable and auto-reverts
- [ ] Heartbeat and Offline detection
- [ ] Audit log: only the altered entry marked, deleted entries and truncation detected
- [ ] Report after every action, PDF export, printing
- [ ] Database encrypted, files 0600, no shell strings anywhere
- [ ] Tests from section 15 pass
- [ ] Documentation lists done, simulated and missing, and the limitations in section 19
