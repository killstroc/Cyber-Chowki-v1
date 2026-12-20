# Add PC with one command: how it works and a manual check

## What the admin does
1. Console: **Users & Groups → Add user** → name, IP, group (and the account name on that PC) → OK.
2. The **Connect PC** window shows ONE short command, at most 79 characters, for example

       curl -fsSk https://192.168.100.10:8443/e/k7m2x9hq4wtd3pn8vcr5zaeb6j|sudo bash

   The address is this Console's lab IP and Agent port (default 8443); the last part is a one-time code.
3. On the user PC open a terminal, type that line (no copy and paste needed), press Enter, type the PC's own sudo password.
4. Watch the four ticks in the Console turn green: script fetched, files downloaded and checked, SSH host key pinned, Agent online.

Close the window early (or press **Cancel**) and the code stops working and the Pending PC is removed again.
**Advanced: manual setup** keeps the old way (token, fingerprint, `setup-user-pc.sh` with scp). **Show fully pinned command** shows the longer variant.

## A PC that was enrolled before (old Console, after a Reset, "User A is Pending")
Type the **same kind of command**. It always replaces the PC's old Agent identity (`--re-enroll`), so nothing extra is needed on the PC:
* PC not in the list yet (for example after a Reset, from scratch): **Add user** → type the command.
* PC already in the list (Pending, Offline): its card → **Reconnect** → type the command. (Add user would refuse the same IP twice.)

## What the command does on the PC
`curl` fetches a plain-text shell script from the Console. Because it can be fetched only once, you cannot preview it at the URL; its full text is the template in `console/core/enroll_service.cpp` (about 30 lines, it prints each step before doing it). The script downloads the Agent, the helper and `setup-user-pc.sh`, checks their SHA-256 against values written inside the script, runs the setup script (account `cyberchowki`, SSH helper, SSH only from the Console, Agent service, enrolment with a one-time token) and reports the PC's SSH host key to the Console, which pins it. No PC password is ever sent anywhere.

## Security, honestly
* The code: 26 characters from a 31-character alphabet without look-alikes (128.8 bits), kept only as a SHA-256 hash, valid 15 minutes, answers only the PC address you typed, script fetchable **once**, each file at most 3 times, host key reported once, never written to the audit log. Everything else gets a bare 404; 10 refused requests from one address in a minute block that address for 5 minutes.
* **The first download of the short command does not check the Console's identity** (`-k`). A check would need the Console's 44-character key pin in the command, which cannot be typed in under 80 characters. Someone who can sit between the PC and the Console on your lab network at that moment could serve a different script and get root on that PC, and could also learn the code. If the real code is used first by them, your PC's request is refused, which you will see as an error. On a network you do not control, use **Show fully pinned command** (`curl -fsSk --pinnedpubkey 'sha256//…'`): curl then refuses any server whose public key is not the Console's. The same pin is used by the script for every later download and for the Agent enrolment (the Agent pins the Console certificate as before).
* `-k` in the pinned form only switches off curl's CA and host-name check, which a self-signed Console certificate cannot pass. The pin is what authenticates the Console.
* Running `curl | sudo bash` trusts the Console you point it at. The script is plain text; the files are checked by SHA-256; the PC needs to reach the Console on the Agent port.
* If you run the command over SSH from another machine, that machine's private address is kept allowed in the SSH firewall rule when `sudo` passes `SSH_CONNECTION` on; otherwise SSH from it stops working (only the Console may use SSH after setup).

## ufw on the PC
If `ufw` is installed and **active** on the PC, the setup script also adds `ufw allow proto tcp from <Console IP> to any port 22 comment cyberchowki-console-ssh`. Without it, the Console's SSH (Close port, Reopen port, Permissions) times out, because ufw drops the packet even though the script's own nftables rule accepts it. ufw that is inactive is never enabled by the script. Re-running the script, Reconnect and `--re-enroll` add no second rule; a changed Console IP replaces the old one. `sudo ./setup-user-pc.sh --remove-ufw-rules` removes only the rules with that comment. Manual fix if you ever need it: `sudo ufw allow from <Console IP> to any port 22 proto tcp`.

## Manual check on a real PC (about 5 minutes)
1. Make sure `build/cyberchowki-agent` is up to date (`cmake --build build`). The Console serves it from there, and `userpc/cyberchowki-helper` and `userpc/setup-user-pc.sh` from the source tree.
2. Add user (a new PC, its real private IP) → read the command → type it on the PC → four ticks turn green; the PC shows Online in Users & Groups.
3. Typing the same command again afterwards must fail with `curl: (22) ... 404`.
4. Add another PC, close the window without running anything: the PC disappears again; typing the command gives 404.
5. Add another PC, wait 15 minutes without running the command: the window says the code expired and the Pending PC is removed.
6. On the PC: `systemctl is-active cyberchowki-agent` is `active`, and `sudo ls /etc/sudoers.d/cyberchowki` exists.
7. Permissions page → Check now: no host-key question appears (the key is already pinned).

## A PC that still has the older install (NEXT_TASK_15)
Before the rename the PC account, files and services were spelled without the "w". Such a PC keeps running, but the Console cannot log in to it any more, so its card shows "This PC runs an older install. Press Reconnect to update it." Press Reconnect and run the command on the PC: the setup script installs everything under the new names first, re-applies the Console's port blocks under the new nftables table, and only then removes the old account, units, sudoers file, ufw rule and tables. If something fails, the old install is left working and the script says what to do. The Agent enrols again, so the PC shows Online again.
