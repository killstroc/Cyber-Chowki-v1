# The project e-mail sender (registration and confirmation codes)

The Console e-mails 6-digit codes (registration, change password, change admin name, sign-in in Gmail mode). They are sent from **one project Gmail account**
that the team sets up once on the Console machine. The admin who registers only types their own Gmail address, admin name and password.

## 1. What to create at Google (once, by the team)
1. Use a Gmail account only for this project (not a personal one).
2. Turn on **2-Step Verification** for it (Google account > Security).
3. Create an **app password** (Google account > Security > 2-Step Verification > App passwords). Google shows 16 letters; a normal Gmail password does not work.

## 2. Save it on the Console machine
```
console/tools/cyberchowki-set-sender          # asks for the Gmail address, then the app password (hidden prompt)
console/tools/cyberchowki-set-sender --test   # sends a test e-mail to an address you type; prints only success or a clear error
```
The app password is typed only at the hidden prompt: it is never echoed, never in shell history, never an argument, never printed.
It is written to two files outside the repository, mode 600, owned by you, in `~/.config/cyberchowki/` (or `$XDG_CONFIG_HOME/cyberchowki`, or the folder in `$CYBERCHOWKI_SENDER_DIR`):
`sender.conf` (address + encrypted app password) and `sender.key` (the random key).
Both file names are in `.gitignore`. Never commit or paste them.

## 3. Registration and dev mode
* Start the Console normally: registration sends the code from the project sender to the Gmail the admin typed. Nothing is created (no organisation, admin or database key) until the code is accepted: 6 digits, 5 minutes, 3 tries, resend wait 30 s then doubling.
* If the sender files are missing the Console says so and does **not** fall back to dev mode. For the lab only, start it with `--dev` (or `CYBERCHOWKI_DEV=1`): the code is then printed in the terminal.
* There is exactly one sender: the project sender file. The Settings page only shows its address (never the app password) and has a **Send test email** button; there is no way to type a sender in the app. A sender that an older Console saved inside the organisation data is ignored (it is not deleted). Dev mode is chosen only by `--dev` / `CYBERCHOWKI_DEV=1` when the Console starts; there is no setting for it.
* Changing the admin e-mail address (Settings) needs the current password and a code sent to the CURRENT address.
* The sender files belong to the machine: Reset organization, Delete organisation, backup restore and uninstall never read, wipe or overwrite them.

## 4. After the demo: revoke the app password
Google account of the project sender > Security > 2-Step Verification > App passwords > remove the entry. Then delete the two files (`rm ~/.config/cyberchowki/sender.conf ~/.config/cyberchowki/sender.key`).

## Renamed script (NEXT_TASK_15)
The script is now `console/tools/cyberchowki-set-sender` and the sender folder is `~/.config/cyberchowki`. An older `~/.config/cyberchoki` folder is moved there automatically when the Console starts (if both exist, the new one is used and the old one is left alone). The old script name still works as a small wrapper that prints "This script was renamed to cyberchowki-set-sender" and runs the new one.

## Why every mail has its own subject (NEXT_TASK_17C)
Gmail groups mails with the same sender and subject into one conversation, so a row of identical "sign-in code" mails looked like one message. Code mails now start with the code ("805402 is your Cyber Chowki sign-in code"; the same for confirmation, registration, password reset and unlock codes) and notice mails carry the local time ("Cyber Chowki: your password was changed (19 Dec, 00:57)"). Every mail also gets a fresh Message-ID and never an In-Reply-To or References header. Privacy note: the code can therefore show in a phone notification preview or the lock screen. It is short-lived (5 minutes, 15 for unlock) and single use, and it is never written to the audit log. Passwords, recovery codes and the app password are never put in a subject.
