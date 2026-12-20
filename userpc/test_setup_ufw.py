#!/usr/bin/env python3
"""Tests for the ufw part of setup-user-pc.sh (NEXT_TASK_10, Fix B) against a fake ufw program.  Run: python3 -I userpc/test_setup_ufw.py
Nothing on the system is touched: the script is sourced (its functions only) with PATH pointing at tests/fixtures/fake_ufw."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "setup-user-pc.sh")
FAKE = os.path.join(HERE, "..", "tests", "fixtures", "fake_ufw")
TAG = "cyberchowki-console-ssh"


class SetupUfw(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cc_setupufw_")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.bin = os.path.join(self.dir, "bin")
        os.makedirs(self.bin)
        self.state = os.path.join(self.dir, "ufw.json")
        self.log = os.path.join(self.dir, "ufw.log")
        self.env = dict(os.environ, FAKE_UFW_STATE=self.state, FAKE_UFW_LOG=self.log)

    def install_fake(self):
        shutil.copy(FAKE, os.path.join(self.bin, "ufw"))
        self.env["PATH"] = self.bin + os.pathsep + os.environ["PATH"]

    def seed(self, active=True, rules=()):
        rs = [{"to": t, "action": "ALLOW IN", "src": s, "comment": c, "v6": v6} for t, s, v6, c in rules]
        with open(self.state, "w") as f:
            json.dump({"active": active, "ipv6": True, "rules": rs}, f)

    def rules(self):
        with open(self.state) as f:
            return [(r["to"] + (" v6" if r["v6"] else ""), r["src"], r["comment"]) for r in json.load(f)["rules"]]

    def calls(self):
        try:
            with open(self.log) as f:
                return [l.strip() for l in f if l.strip()]
        except OSError:
            return []

    def sh(self, code, dry=0):
        p = subprocess.run(["bash", "-c", 'source "$1"; shift; DRY=%d; %s' % (dry, code), "bash", SCRIPT], capture_output=True, text=True, env=self.env, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        return p.stdout

    def test_active_ufw_gets_one_console_only_rule(self):
        self.install_fake(); self.seed(rules=[("80/tcp", "Anywhere", False, ""), ("80/tcp", "Anywhere", True, "")])
        out = self.sh('ufw_sync_console_ssh 192.168.100.10')
        self.assertIn("allowed through ufw only from: 192.168.100.10", out)
        self.assertEqual(self.rules()[-1], ("22/tcp", "192.168.100.10", TAG))
        self.assertEqual(sum(1 for r in self.rules() if r[0].startswith("22/")), 1)
        self.assertFalse(any(r[0].startswith("22/") and r[1] == "Anywhere" for r in self.rules()))                  # never open to everyone
        self.assertEqual(sum(1 for r in self.rules() if r[0].startswith("80/")), 2)                                  # other rules untouched

    def test_rerun_creates_no_duplicate(self):
        self.install_fake(); self.seed()
        for _ in range(3):
            self.sh('ufw_sync_console_ssh 192.168.100.10')
        self.assertEqual([r for r in self.rules() if r[2] == TAG], [("22/tcp", "192.168.100.10", TAG)])

    def test_console_ip_change_replaces_the_old_rule(self):
        self.install_fake(); self.seed(rules=[("8080/tcp", "Anywhere", False, "")])
        self.sh('ufw_sync_console_ssh 192.168.100.10')
        out = self.sh('ufw_sync_console_ssh 192.168.100.11')
        ours = [r for r in self.rules() if r[2] == TAG]
        self.assertEqual(ours, [("22/tcp", "192.168.100.11", TAG)])
        self.assertIn("removing the old ufw rule", out)
        self.assertIn(("8080/tcp", "Anywhere", ""), self.rules())

    def test_extra_allowed_sources(self):
        self.install_fake(); self.seed()
        self.sh('ufw_sync_console_ssh 192.168.100.10 10.0.0.5')
        self.assertEqual(sorted(r[1] for r in self.rules() if r[2] == TAG), ["10.0.0.5", "192.168.100.10"])
        self.sh('ufw_sync_console_ssh 192.168.100.10')                                                               # --also-allow-ssh-from dropped: its rule goes
        self.assertEqual([r[1] for r in self.rules() if r[2] == TAG], ["192.168.100.10"])

    def test_inactive_ufw_is_not_touched_or_enabled(self):
        self.install_fake(); self.seed(active=False)
        out = self.sh('ufw_sync_console_ssh 192.168.100.10')
        self.assertIn("inactive", out); self.assertIn("not enabled", out)
        self.assertEqual(self.rules(), [])
        self.assertFalse(any(c.startswith("allow") or "enable" in c or "delete" in c for c in self.calls()))

    def test_missing_ufw_does_nothing(self):
        if shutil.which("ufw"):
            self.skipTest("a real ufw is installed on this machine")
        out = self.sh('ufw_sync_console_ssh 192.168.100.10')
        self.assertIn("ufw is not installed", out)

    def test_dry_run_changes_nothing(self):
        self.install_fake(); self.seed()
        out = self.sh('ufw_sync_console_ssh 192.168.100.10', dry=1)
        self.assertIn("[dry-run]", out)
        self.assertEqual(self.rules(), []); self.assertFalse(any(c.startswith("allow") or "delete" in c for c in self.calls()))

    def test_remove_takes_only_our_rules(self):
        self.install_fake()
        self.seed(rules=[("22/tcp", "192.168.100.10", False, TAG), ("22/tcp", "10.9.9.9", False, "my own ssh rule"), ("22/tcp", "Anywhere", False, ""), ("80/tcp", "Anywhere", False, ""), ("5353/udp", "Anywhere", True, "")])
        self.sh('ufw_remove_ours')
        self.assertEqual(self.rules(), [("22/tcp", "10.9.9.9", "my own ssh rule"), ("22/tcp", "Anywhere", ""), ("80/tcp", "Anywhere", ""), ("5353/udp v6", "Anywhere", "")])

    def test_the_script_flag_refuses_without_root_and_dry_run_is_safe(self):
        self.install_fake(); self.seed(rules=[("22/tcp", "192.168.100.10", False, TAG)])
        p = subprocess.run(["bash", SCRIPT, "--remove-ufw-rules", "--dry-run"], capture_output=True, text=True, env=self.env, timeout=30)
        self.assertEqual(p.returncode, 0, p.stderr); self.assertIn("[dry-run]", p.stdout); self.assertEqual(len(self.rules()), 1)
        if os.geteuid() != 0:
            p = subprocess.run(["bash", SCRIPT, "--remove-ufw-rules"], capture_output=True, text=True, env=self.env, timeout=30)
            self.assertNotEqual(p.returncode, 0); self.assertEqual(len(self.rules()), 1)

    def test_script_is_valid_bash_and_never_enables_ufw(self):
        self.assertEqual(subprocess.run(["bash", "-n", SCRIPT]).returncode, 0)
        with open(SCRIPT) as f:
            text = f.read()
        self.assertNotIn("ufw enable", text); self.assertNotIn("ufw --force enable", text); self.assertNotIn("ufw reset", text)
        self.assertNotRegex(text, r"ufw allow[^\n]*port 22[^\n]*\n[^\n]*Anywhere")


if __name__ == "__main__":
    unittest.main(verbosity=1)
