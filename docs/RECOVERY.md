# Recovery codes and Forgot password (NEXT_TASK_16)

## Why
The database key is made from the admin password. If the password is forgotten, "e-mail a code, then set a new password" alone cannot work: the old key cannot be derived any more.
Password managers solve this with a **recovery key** made at setup. Cyber Chowki does the same with its 8 recovery codes (the codes the older screens called "backup codes").

## How it works
* 8 recovery codes, each **20 characters** from a 32-letter alphabet (about **100 bits**), shown as `XXXX-XXXX-XXXX-XXXX-XXXX`. Made with libsodium's secure random source.
* Each code also **wraps a second copy of the database key**: `wrap = XChaCha20-Poly1305(key = Argon2id(code, salt), plaintext = key)`.
  The 8 wraps are in one file, `recovery.wraps` (mode 600), next to `master.salt`. A code itself is never stored; the database only keeps its HMAC to know if it was used.
* A code is **single use for any purpose**: signing in with it, or resetting a password with it, uses it up.
* The wraps must always match the current key. So **every time the key changes** (setup, Change password, Forgot password, Regenerate) new codes are made and the new wraps replace the old ones in the **same swap** as the re-key. The new database is built and checked first, the old one is kept until the new one opens; a stop between the renames is repaired at the next start. Regenerate (key unchanged) writes `recovery.wraps.new`, commits the new code hashes with the new file's id in one database transaction, then renames; a stop after the commit is finished at the next sign-in.
* Reset / start-over removes `recovery.wraps` with the database. The e-mail sender files are never touched.

## Forgot password (login card, "Forgot password?")
1. Admin name or e-mail. The flow **always** goes on, even for an unknown name; only the **stored** admin address is ever mailed.
2. The e-mailed code (6 digits, 5 minutes, resend wait 30 s then doubling). "Use a recovery code instead" is **not** offered: both are needed.
3. **One** recovery code. Wrong, used or unknown all give the same message. **3 failed tries in total** (steps 2 and 3 together) end the flow and block a new Forgot password for 5 minutes.
4. The new password (the shared policy), a confirm field; then the database is re-keyed with the unwrapped key, 8 **new** codes are made and shown once ("I saved them"), any account lock and the failed-login counters are cleared, the audit log gets `password_reset_by_recovery` (no secrets) and a notice is mailed to the admin address. The flow ends on the login card; nobody is signed in automatically.

If `recovery.wraps` is missing or damaged, step 3 says so and offers **Reset organisation** (erases the data of this Console).

## Existing database (migration)
An organisation made before this task has no `recovery.wraps` and only hashes of its old 12-character codes. After a normal login a **required card "Create recovery codes"** makes 8 new codes and the wraps, shows them once and audits `recovery_codes_created`. The old backup codes stop working when the new ones exist. Until then the old codes still sign in.

## Honest limits
* Someone who has **both** the admin mailbox **and one unused recovery code** can reset the password. Keep the codes **offline** (paper or a password manager), never in the mailbox.
* If the password **and all** recovery codes are lost, the data cannot be opened: the only way is Reset organisation (erase and set up again).
* `recovery.wraps` next to the database is useless without a code: each wrap is protected by Argon2id over a code with about 100 bits.
* Anyone who can read the data folder AND guess a code offline is limited by Argon2id cost per guess; 100 bits makes guessing impractical.
* An unknown name and a real name look the same except when the project sender is missing (then only a real name reports "no sender").
