#!/usr/bin/env python3
"""Tests for the old-install migration in setup-user-pc.sh (NEXT_TASK_15, part C2) on a FAKE ROOT.  Run: python3 -I userpc/test_setup_migrate.py
Nothing on the system is touched: the script is sourced (functions only), every path variable points into a temp folder, and id / nft / systemctl / userdel /
install are shell functions that only write to a log.  ufw is the fake from tests/fixtures/fake_ufw.
Order that is checked: the new install is verified first; the helper state is copied and re-applied under the NEW table (helper --restore) BEFORE the old
nft table is deleted; the old units, account, sudoers file, ufw rule and nft tables go last; any failure before that leaves the OLD install untouched."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "setup-user-pc.sh")
FAKE_UFW = os.path.join(HERE, "..", "tests", "fixtures", "fake_ufw")
OLD_TAG, NEW_TAG = "cyberchoki-console-ssh", "cyberchowki-console-ssh"
STATE = {"counter": 2, "closed": [{"port": 3306, "proto": "tcp", "ufw": "removed"}, {"port": 23, "proto": "tcp"}], "sshd": {}, "changes": [], "ufw_removed": {"3306/tcp": ["allow 3306/tcp"]}}

PRELUDE = r'''
source "$SCRIPT"; set +e
R="$ROOT"; DRY=0; FIREWALL=${FIREWALL:-1}; AGENT=${AGENT:-1}
OLD_HELPER_DST="$R/old/usr/local/bin/cyberchoki-helper"; OLD_STATE_DIR="$R/old/var/lib/cyberchoki-helper"; OLD_ACL_CONF_DIR="$R/old/etc/cyberchoki-helper"
OLD_SUDOERS_FILE="$R/old/etc/sudoers.d/cyberchoki"; OLD_SSHD_DROPIN="$R/old/etc/ssh/00-cyberchoki.conf"; NEW_SSHD_DROPIN="$R/new/etc/ssh/00-cyberchowki.conf"
OLD_AGENT_DST="$R/old/usr/local/bin/cyberchoki-agent"; OLD_AGENT_CONF_DIR="$R/old/etc/cyberchoki-agent"; OLD_AGENT_STATE="$R/old/var/lib/cyberchoki-agent"; OLD_AGENT_LOG="$R/old/var/log/cyberchoki-agent.log"
OLD_AGENT_UNIT="$R/old/etc/systemd/cyberchoki-agent.service"; OLD_FW_UNIT="$R/old/etc/systemd/cyberchoki-firewall.service"; OLD_FW_DIR="$R/old/etc/cyberchoki"
HELPER_DST="$R/new/usr/local/bin/cyberchowki-helper"; STATE_DIR="$R/new/var/lib/cyberchowki-helper"; ACL_CONF_DIR="$R/new/etc/cyberchowki-helper"; ACL_ROOTS_FILE="$ACL_CONF_DIR/acl-roots"
SUDOERS_FILE="$R/new/etc/sudoers.d/cyberchowki"; FW_UNIT="$R/new/etc/systemd/cyberchowki-firewall.service"; AGENT_UNIT="$R/new/etc/systemd/cyberchowki-agent.service"; AGENT_STATE="$R/new/var/lib/cyberchowki-agent"
log() { echo "$*" >> "$LOG"; }
install() { if [ "$1" = -d ]; then shift; while [ $# -gt 0 ]; do case "$1" in -m|-o|-g) shift 2;; *) mkdir -p "$1"; shift;; esac; done; fi; }
nft() { log "nft $*"; if [ "$1 $2 $3 $4" = "list table inet cyberchowki_ssh" ]; then [ "${NEW_SSH_TABLE_OK:-1}" = 1 ]; return; fi; return 0; }
systemctl() { log "systemctl $*"; }
userdel() { log "userdel $*"; }
id() { case "$1" in cyberchowki) [ "${NEW_ACCOUNT:-1}" = 1 ];; cyberchoki) [ "${OLD_ACCOUNT_EXISTS:-1}" = 1 ];; *) return 1;; esac; }
'''


class Migrate(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="cc_migrate_")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.log = os.path.join(self.root, "log")
        self.bin = os.path.join(self.root, "bin"); os.makedirs(self.bin)
        shutil.copy(FAKE_UFW, os.path.join(self.bin, "ufw"))
        self.ufw_state = os.path.join(self.root, "ufw.json")
        self.env = dict(os.environ, SCRIPT=SCRIPT, ROOT=self.root, LOG=self.log, FAKE_UFW_STATE=self.ufw_state, FAKE_UFW_LOG=os.path.join(self.root, "ufw.log"), PATH=self.bin + os.pathsep + os.environ["PATH"])

    def p(self, *a): return os.path.join(self.root, *a)

    def put(self, rel, text="x\n", mode=0o644):
        path = self.p(rel); os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f: f.write(text)
        os.chmod(path, mode)

    def make_old(self):
        for rel in ("old/usr/local/bin/cyberchoki-helper", "old/usr/local/bin/cyberchoki-agent", "old/etc/sudoers.d/cyberchoki", "old/etc/systemd/cyberchoki-agent.service", "old/etc/systemd/cyberchoki-firewall.service",
                    "old/etc/cyberchoki/ssh-firewall.nft", "old/etc/cyberchoki-agent/agent.conf", "old/var/lib/cyberchoki-agent/device.json", "old/etc/cyberchoki-helper/acl-roots", "old/etc/ssh/00-cyberchoki.conf"):
            self.put(rel)
        self.put("old/var/lib/cyberchoki-helper/state.json", json.dumps(STATE), 0o600)
        with open(self.ufw_state, "w") as f:
            json.dump({"active": True, "ipv6": True, "rules": [
                {"to": "22/tcp", "action": "ALLOW IN", "src": "192.168.100.10", "comment": OLD_TAG, "v6": False},
                {"to": "22/tcp", "action": "ALLOW IN", "src": "192.168.100.10", "comment": NEW_TAG, "v6": False},
                {"to": "80/tcp", "action": "ALLOW IN", "src": "Anywhere", "comment": "", "v6": False}]}, f)

    def make_new(self, enrolled=True):
        helper = self.p("new/usr/local/bin/cyberchowki-helper"); os.makedirs(os.path.dirname(helper), exist_ok=True)
        with open(helper, "w") as f:
            f.write('#!/bin/sh\necho "helper $*" >> "$LOG"\ncp "$ROOT/new/var/lib/cyberchowki-helper/state.json" "$ROOT/state_seen_by_restore.json" 2>/dev/null\n[ "${HELPER_FAILS:-0}" = 1 ] && exit 3\nexit 0\n')
        os.chmod(helper, 0o755)
        for rel in ("new/etc/sudoers.d/cyberchowki", "new/etc/systemd/cyberchowki-firewall.service", "new/etc/systemd/cyberchowki-agent.service"):
            self.put(rel)
        if enrolled: self.put("new/var/lib/cyberchowki-agent/device.json")

    def run_migrate(self, extra_env=None, fn="migrate_old_install"):
        env = dict(self.env, **(extra_env or {}))
        pr = subprocess.run(["bash", "-c", PRELUDE + "\n" + fn + "\necho RC=$?"], capture_output=True, text=True, env=env, timeout=30)
        self.assertIn("RC=", pr.stdout, pr.stderr + pr.stdout)
        return int(pr.stdout.rsplit("RC=", 1)[1].split()[0]), pr.stdout

    def calls(self):
        try:
            with open(self.log) as f: return [l.strip() for l in f if l.strip()]
        except OSError: return []

    def ufw_rules(self):
        with open(self.ufw_state) as f: return [(r["to"], r["src"], r["comment"]) for r in json.load(f)["rules"]]

    def old_intact(self):
        for rel in ("old/usr/local/bin/cyberchoki-helper", "old/etc/sudoers.d/cyberchoki", "old/etc/systemd/cyberchoki-agent.service", "old/etc/systemd/cyberchoki-firewall.service", "old/var/lib/cyberchoki-helper/state.json", "old/var/lib/cyberchoki-agent/device.json"):
            self.assertTrue(os.path.exists(self.p(rel)), rel + " was removed")

    # ------------------------------------------------------------------------------------------------------------------------------
    def test_full_migration_order(self):
        self.make_old(); self.make_new(); rc, out = self.run_migrate()
        self.assertEqual(rc, 0, out)
        calls = self.calls()
        restore = calls.index("helper --restore")
        deletes = [i for i, c in enumerate(calls) if c.startswith("nft delete table inet")]
        self.assertTrue(deletes, calls)
        self.assertTrue(all(i > restore for i in deletes), "an old nft table was deleted BEFORE the blocks were re-applied: " + str(calls))
        self.assertLess(restore, min(i for i, c in enumerate(calls) if c.startswith("systemctl disable")))          # old units stop only after the new blocks are active
        self.assertLess(restore, calls.index("userdel -r cyberchoki"))                                              # the account goes last
        self.assertIn("nft delete table inet cyberchoki_ssh", calls); self.assertIn("nft delete table inet cyberchoki", calls)
        self.assertNotIn("nft delete table inet cyberchowki", calls)                                                # the new tables are never deleted
        self.assertNotIn("nft delete table inet cyberchowki_ssh", calls)
        with open(self.p("new/var/lib/cyberchowki-helper/state.json")) as f: self.assertEqual(json.load(f), STATE)  # blocked ports and stored ufw rules came over
        with open(self.p("state_seen_by_restore.json")) as f: self.assertEqual(json.load(f)["closed"], STATE["closed"])   # the state was there when --restore ran
        self.assertEqual(os.stat(self.p("new/var/lib/cyberchowki-helper/state.json")).st_mode & 0o777, 0o600)
        for rel in ("old/usr/local/bin/cyberchoki-helper", "old/etc/sudoers.d/cyberchoki", "old/etc/systemd/cyberchoki-agent.service", "old/etc/systemd/cyberchoki-firewall.service", "old/var/lib/cyberchoki-helper", "old/var/lib/cyberchoki-agent", "old/etc/cyberchoki", "old/etc/ssh/00-cyberchoki.conf"):
            self.assertFalse(os.path.exists(self.p(rel)), rel + " is still there")
        self.assertTrue(os.path.exists(self.p("new/etc/ssh/00-cyberchowki.conf")))                                  # the sshd protections stay (same content, new name)
        self.assertTrue(os.path.exists(self.p("new/etc/cyberchowki-helper/acl-roots")))
        self.assertEqual(sorted(self.ufw_rules()), sorted([("22/tcp", "192.168.100.10", NEW_TAG), ("80/tcp", "Anywhere", "")]))   # only the OLD comment's rule went; other rules untouched
        self.assertTrue(os.path.exists(self.p("new/usr/local/bin/cyberchowki-helper")) and os.path.exists(self.p("new/var/lib/cyberchowki-agent/device.json")))

    def test_new_install_incomplete_leaves_old_intact(self):
        self.make_old(); self.make_new()
        rc, out = self.run_migrate({"NEW_SSH_TABLE_OK": "0"})                                                        # step 1 failed: the new nft table is not there
        self.assertEqual(rc, 1, out); self.assertIn("old install keeps working", out)
        self.old_intact()
        self.assertFalse(any(c.startswith(("nft delete", "userdel", "systemctl disable")) for c in self.calls()), self.calls())
        self.assertNotIn("helper --restore", self.calls()); self.assertFalse(os.path.exists(self.p("new/var/lib/cyberchowki-helper/state.json")))
        self.assertIn(("22/tcp", "192.168.100.10", OLD_TAG), self.ufw_rules())

    def test_missing_new_helper_or_account_leaves_old_intact(self):
        self.make_old(); self.make_new(); os.remove(self.p("new/etc/sudoers.d/cyberchowki"))
        rc, out = self.run_migrate(); self.assertEqual(rc, 1, out); self.assertIn("sudoers", out); self.old_intact()
        self.put("new/etc/sudoers.d/cyberchowki"); rc, out = self.run_migrate({"NEW_ACCOUNT": "0"}); self.assertEqual(rc, 1, out); self.assertIn("account", out); self.old_intact()
        self.assertFalse(any(c.startswith(("nft delete", "userdel")) for c in self.calls()))

    def test_restore_failure_leaves_old_intact_and_blocks_stay(self):
        self.make_old(); self.make_new(); rc, out = self.run_migrate({"HELPER_FAILS": "1"})
        self.assertEqual(rc, 1, out); self.assertIn("left as it is", out); self.old_intact()
        self.assertIn("helper --restore", self.calls())
        self.assertFalse(any(c.startswith(("nft delete", "userdel", "systemctl disable")) for c in self.calls()), self.calls())       # the old table (and its blocks) was never deleted

    def test_agent_not_enrolled_keeps_the_old_agent(self):
        self.make_old(); self.make_new(enrolled=False); rc, out = self.run_migrate()
        self.assertEqual(rc, 0, out); self.assertIn("old Agent is still installed", out)
        self.assertTrue(os.path.exists(self.p("old/var/lib/cyberchoki-agent/device.json")) and os.path.exists(self.p("old/etc/systemd/cyberchoki-agent.service")))
        self.assertFalse(os.path.exists(self.p("old/usr/local/bin/cyberchoki-helper")))                              # the rest is migrated
        self.assertNotIn("systemctl disable --now cyberchoki-agent.service", self.calls())

    def test_nothing_to_migrate_does_nothing(self):
        self.make_new(); rc, out = self.run_migrate({"OLD_ACCOUNT_EXISTS": "0"}); self.assertEqual(rc, 0, out); self.assertEqual(self.calls(), []); self.assertNotIn("Older install", out)

    def test_existing_new_state_is_not_overwritten(self):
        self.make_old(); self.make_new(); self.put("new/var/lib/cyberchowki-helper/state.json", '{"counter": 9, "closed": [], "sshd": {}, "changes": []}', 0o600)
        rc, out = self.run_migrate(); self.assertEqual(rc, 0, out); self.assertIn("kept as it is", out)
        with open(self.p("new/var/lib/cyberchowki-helper/state.json")) as f: self.assertEqual(json.load(f)["counter"], 9)

    def test_dry_run_changes_nothing(self):
        self.make_old(); rc, out = self.run_migrate(fn="DRY=1; migrate_old_install"); self.assertEqual(rc, 0, out); self.assertIn("dry-run", out); self.old_intact(); self.assertEqual(self.calls(), [])

    def test_new_names_are_used_by_the_script(self):
        with open(SCRIPT) as f: txt = f.read()
        for want in ('ACCOUNT="cyberchowki"', 'SUDOERS_FILE="/etc/sudoers.d/cyberchowki"', 'UFW_COMMENT="cyberchowki-console-ssh"', "nft delete table inet cyberchowki_ssh", 'STATE_DIR="/var/lib/cyberchowki-helper"', 'AGENT_STATE="/var/lib/cyberchowki-agent"', "cyberchowki-firewall.service"):
            self.assertIn(want, txt)


if __name__ == "__main__":
    unittest.main()
