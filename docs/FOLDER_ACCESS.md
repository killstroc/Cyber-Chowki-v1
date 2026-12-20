# Folder and file access per group: setup and manual check

## Set up (or update) a PC

The feature needs the newer helper and the `acl` package on every user PC. Run the setup script **again** on each PC. It is safe to repeat: it replaces the helper, installs `acl`, creates `/srv/cyberchowki-share` only if it is missing (an existing folder and its permissions are left alone), and does not touch the Agent enrollment.

Copy the new `userpc/` folder to the PC (at least `setup-user-pc.sh` and `cyberchowki-helper`) and run the **same command the Console shows** on the Users page ("Setup command"), without the token (the Agent is already enrolled), for example:

    sudo ./setup-user-pc.sh --console 192.168.100.10:8443 --ssh-pubkey "ssh-ed25519 AAAA... (the key shown by the Console)" --no-agent

Optional: add `--acl-root /srv/data` (repeatable) for each extra managed folder, and add the same folders in the Console under **Settings, Managed folders for folder access**. Use `--dry-run` first to see every step. A folder is refused if it is `/`, a system folder, a user's home folder, or contains one.

Then set the **account name on the PC** of each user: Users & Groups, Edit user, "Account name on this user's PC" (the default is the first word of the name in lower case). It must be an existing normal account on that PC.

## Manual check list (about 10 minutes, one PC, one test group)

1. On the PC: `sudo sh -c 'echo hello > /srv/cyberchowki-share/test.txt'`. The file is owned by root and others have no access.
2. In the Console: Permissions, "Folder and file access". Choose the user's group and that PC. Expand `/srv/cyberchowki-share`, select `test.txt`.
3. Tick **Read** only, leave Write and Execute empty. The preview must say *Group <name>: read, no execute, on /srv/cyberchowki-share/test.txt*. Press **Apply** and confirm. The status line shows "Done" and the history gets a row with Undo. (A report and an audit entry are written.)
4. On the PC, check the group exists and the account is in it: `getent group cc_<group>` and `id <pcuser>`. The user must **log out and in again** for the new group to count.
5. Check read works and write fails (replace `<pcuser>`):
   - `sudo -u <pcuser> cat /srv/cyberchowki-share/test.txt` prints `hello`. If this still says "Permission denied", the folder `/srv/cyberchowki-share` itself is mode 0750 root: the group needs **Execute** (enter) on the folder too, so also select the folder and tick **Read + Execute**.
   - `sudo -u <pcuser> sh -c 'echo x >> /srv/cyberchowki-share/test.txt'` must fail with "Permission denied".
   - `getfacl /srv/cyberchowki-share/test.txt` shows `group:cc_<group>:r--` and `other::---`.
6. In the Console press **Undo** on that history row and confirm. `getfacl` no longer shows the `cc_` entry and `cat` as that user fails again.
7. Try to break it: no path outside the managed folder can be chosen in the Console. On the PC, `ssh cyberchowki@<pc>` cannot be used for anything else, and a symlink inside the share (`sudo ln -s /etc /srv/cyberchowki-share/etc_link`) is shown as "link, not followed" and cannot be selected.
8. Look at the Audit Log: `acl_read`, `acl_changed` and `acl_undone` entries, and at Reports for "Folder access changed" and "Folder access change undone".
