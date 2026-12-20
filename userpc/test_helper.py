#!/usr/bin/env python3
"""Tests for cyberchowki-helper.  Run: python3 -I userpc/test_helper.py   (no root, nothing on the system is touched)."""
import importlib.machinery
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
HELPER = os.path.join(HERE, "cyberchowki-helper")
CASES = os.path.join(HERE, "..", "tests", "fixtures", "ssh_action_cases.txt")
ACL_CASES = os.path.join(HERE, "..", "tests", "fixtures", "acl_action_cases.txt")
loader = importlib.machinery.SourceFileLoader("helper", HELPER)
spec = importlib.util.spec_from_loader("helper", loader)
H = importlib.util.module_from_spec(spec)
loader.exec_module(H)


def decode(s):
    return s.replace("\\n", "\n").replace("\\t", "\t")


def load_cases():
    out = []
    with open(CASES) as f:
        for ln in f:
            ln = ln.rstrip("\n")
            if not ln or ln.startswith("#"):
                continue
            out.append((ln[0], decode(ln[2:] if len(ln) > 2 else "")))
    return out


class Grammar(unittest.TestCase):
    def test_shared_cases(self):
        cases = load_cases()
        self.assertGreater(len(cases), 100)
        for verdict, action in cases:
            try:
                H.parse_action(action)
                ok = True
            except H.ActionError:
                ok = False
            self.assertEqual(ok, verdict == "V", "grammar disagrees on %r (expected %s)" % (action, verdict))

    def test_never_raises_anything_but_actionerror(self):
        for bad in ["\x00", "a" * 600, "close_port " + "9" * 200 + " tcp", "ü", "list_findings id", None, 5, "close_port ٣ tcp"]:
            with self.assertRaises(H.ActionError):
                H.parse_action(bad)


class Dry(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cc_helper_")
        self.addCleanup(shutil.rmtree, self.dir, True)

    def call(self, *action, fake=None):
        cmd = [sys.executable, "-I", HELPER, "--dry-run", "--state-dir", self.dir]
        if fake:
            cmd += ["--fake-system", fake]
        p = subprocess.run(cmd + [" ".join(action)], capture_output=True, text=True, timeout=20)
        self.assertEqual(p.stderr, "")
        return json.loads(p.stdout), p.returncode

    def test_list_findings(self):
        r, rc = self.call("list_findings")
        self.assertTrue(r["ok"] and r["dry_run"] and rc == 0)
        by = {f["item"]: f for f in r["findings"]}
        self.assertEqual(by["Service vsftpd"]["status"], "bad")
        self.assertEqual(by["Service vsftpd"]["fix_action"], "stop_service vsftpd")
        self.assertEqual(by["Service smbd"]["status"], "ok")                       # inactive
        self.assertEqual(by["sshd PermitRootLogin"]["status"], "bad")
        self.assertEqual(by["sshd X11Forwarding"]["fix_action"], "set_sshd_option X11Forwarding no")
        self.assertEqual(by["Folder /srv/shared"]["status"], "bad")                # 777
        self.assertEqual(by["Folder /srv/shared"]["fix_action"], "set_path_perm /srv/shared root 750")
        self.assertEqual(r["closed_ports"], [])
        for f in r["findings"]:
            if f.get("fix_action"):
                H.parse_action(f["fix_action"])                                    # every suggested fix is itself valid

    def test_close_open_and_rollback(self):
        r, _ = self.call("close_port", "23", "tcp")
        self.assertTrue(r["ok"]) ; self.assertEqual((r["change_id"], r["previous"], r["current"]), ("c-0001", "open", "closed"))
        self.assertIn("nft table inet cyberchowki: 23/tcp", r["would"][0])
        r, _ = self.call("close_port", "23", "tcp")
        self.assertTrue(r["ok"] and "change_id" not in r and "already" in r["note"])      # idempotent
        r, _ = self.call("close_port", "161", "udp")
        self.assertEqual(r["change_id"], "c-0002")
        lst, _ = self.call("list_findings")
        self.assertEqual(sorted(lst["closed_ports"]), ["161/udp", "23/tcp"])
        r, _ = self.call("rollback", "c-0001")
        self.assertTrue(r["ok"] and r["rolled_back"])
        lst, _ = self.call("list_findings")
        self.assertEqual(lst["closed_ports"], ["161/udp"])                          # only the rolled-back rule is gone
        r, rc = self.call("rollback", "c-0001")
        self.assertFalse(r["ok"]) ; self.assertEqual(rc, 1) ; self.assertIn("already rolled back", r["error"])
        r, _ = self.call("open_port", "161", "udp")                                 # reopen = a change that can be undone too
        self.assertEqual((r["previous"], r["current"]), ("closed", "open"))
        r, _ = self.call("open_port", "161", "udp")
        self.assertTrue(r["ok"] and "change_id" not in r)
        r, _ = self.call("rollback", r.get("change_id", "c-0004"))
        r, _ = self.call("rollback", "c-0003")
        self.assertTrue(r["ok"])
        lst, _ = self.call("list_findings")
        self.assertEqual(lst["closed_ports"], ["161/udp"])                          # undoing the reopen blocks it again

    def test_service_stop_and_rollback(self):
        r, _ = self.call("stop_service", "vsftpd")
        self.assertTrue(r["ok"]) ; self.assertEqual(r["previous"], "active, enabled") ; self.assertEqual(r["current"], "inactive")
        self.assertIn("systemctl disable --now vsftpd", r["would"])
        lst, _ = self.call("list_findings")
        self.assertEqual({f["item"]: f for f in lst["findings"]}["Service vsftpd"]["status"], "ok")
        r, _ = self.call("stop_service", "vsftpd")
        self.assertIn("already inactive", r["note"])
        r, _ = self.call("rollback", "c-0001")
        self.assertTrue(r["ok"]) ; self.assertIn("restore vsftpd active=True enabled=enabled", r["would"])
        lst, _ = self.call("list_findings")
        self.assertEqual({f["item"]: f for f in lst["findings"]}["Service vsftpd"]["status"], "bad")

    # ---- NEXT_TASK_26 B: the services inventory and the generic stop/start of one unit
    def test_list_services_read_only(self):
        r, _ = self.call("list_services")
        self.assertTrue(r["ok"]) ; self.assertIn("apache2.service loaded active running", r["units"]) ; self.assertIn("ssh.service enabled", r["files"])
        self.assertFalse(os.path.exists(os.path.join(self.dir, "state.json")) and json.load(open(os.path.join(self.dir, "state.json"))).get("counter", 0) > 0)

    def test_unit_stop_and_exact_undo(self):
        r, _ = self.call("stop_unit", "apache2.service")
        self.assertTrue(r["ok"]) ; self.assertEqual(r["previous"], "active, enabled") ; self.assertIn("systemctl disable --now apache2.service", r["would"])
        r2, _ = self.call("rollback", r["change_id"])
        self.assertTrue(r2["ok"]) ; self.assertIn("restore apache2.service active=True enabled=enabled", r2["would"])
        r, _ = self.call("stop_unit", "avahi-daemon.service")            # running but disabled: stopped only, never enabled again later
        self.assertIn("systemctl stop avahi-daemon.service", r["would"]) ; self.assertNotIn("disable", " ".join(r["would"]))
        r2, _ = self.call("rollback", r["change_id"])
        self.assertIn("restore avahi-daemon.service active=True enabled=disabled", r2["would"])
        r, _ = self.call("start_unit", "cups.service")                    # static unit: started, undo stops it, no enable/disable
        self.assertTrue(r["ok"])
        r2, _ = self.call("rollback", r["change_id"])
        self.assertIn("restore cups.service active=False enabled=static", r2["would"])

    def test_unit_refuses_protected_and_forged_names(self):
        for bad in ("ssh.service", "sshd.service", "cyberchowki-agent.service", "NetworkManager.service", "dbus.service", "systemd-logind.service", "polkit.service",
                    "getty@tty1.service", "serial-getty@ttyS0.service", "lightdm.service", "user@1000.service", "udev.service", "ufw.service", "nftables.service"):
            r, rc = self.call("stop_unit", bad)
            self.assertFalse(r["ok"], bad) ; self.assertIn("protected", r["error"], bad)
        for bad in ("ssh.service;reboot", "apache2", "apache2.service;id", "../apache2.service", "a$(id).service", "apache2.service&&id", ".service"):
            try:
                r, rc = self.call("stop_unit", bad)
            except Exception:
                continue
            self.assertFalse(r["ok"], bad)
        r, _ = self.call("stop_unit", "nosuch.service")
        self.assertFalse(r["ok"]) ; self.assertIn("not installed", r["error"])

    def test_service_not_installed(self):
        fake = os.path.join(self.dir, "f.json")
        with open(fake, "w") as f:
            json.dump({"services": {}}, f)
        r, rc = self.call("stop_service", "vsftpd", fake=fake)
        self.assertFalse(r["ok"]) ; self.assertIn("not installed", r["error"])

    def test_sshd_option_and_rollback(self):
        r, _ = self.call("set_sshd_option", "PermitRootLogin", "no")
        self.assertTrue(r["ok"]) ; self.assertEqual((r["previous"], r["current"]), ("yes", "no"))
        self.assertEqual([w for w in r["would"] if w.startswith(("sshd", "systemctl"))], ["sshd -t", "systemctl reload ssh"])
        r, _ = self.call("set_sshd_option", "PermitRootLogin", "no")
        self.assertIn("already", r["note"])
        lst, _ = self.call("list_findings")
        self.assertEqual({f["item"]: f for f in lst["findings"]}["sshd PermitRootLogin"]["status"], "ok")
        r, _ = self.call("rollback", "c-0001")
        self.assertTrue(r["ok"])
        lst, _ = self.call("list_findings")
        self.assertEqual({f["item"]: f for f in lst["findings"]}["sshd PermitRootLogin"]["current"], "yes")     # back to the original

    def test_path_perm_and_rollback(self):
        r, _ = self.call("set_path_perm", "/srv/shared", "staff", "750")
        self.assertTrue(r["ok"]) ; self.assertEqual((r["previous"], r["current"]), ("777 root", "750 staff"))
        lst, _ = self.call("list_findings")
        self.assertEqual({f["item"]: f for f in lst["findings"]}["Folder /srv/shared"]["status"], "ok")
        r, _ = self.call("set_path_perm", "/srv/shared", "nosuchgroup", "750")
        self.assertFalse(r["ok"]) ; self.assertIn("does not exist", r["error"])
        r, _ = self.call("set_path_perm", "/home/shared", "root", "750")
        self.assertFalse(r["ok"]) ; self.assertIn("does not exist", r["error"])         # folder missing on this fake PC
        r, _ = self.call("rollback", "c-0001")
        self.assertTrue(r["ok"]) ; self.assertTrue(any("chmod 777" in w for w in r["would"]))
        lst, _ = self.call("list_findings")
        self.assertEqual({f["item"]: f for f in lst["findings"]}["Folder /srv/shared"]["current"], "777 root")

    def test_refusals_never_touch_state(self):
        for bad in ["close_port 22 tcp", "close_port 8443 tcp", "stop_service sshd", "set_path_perm /etc root 750",
                    "close_port 23 tcp; id", "rollback nope", "rm -rf /", ""]:
            r, rc = self.call(bad)
            self.assertFalse(r["ok"]) ; self.assertEqual(rc, 1) ; self.assertIn("refused", r["error"])
        self.assertFalse(os.path.exists(os.path.join(self.dir, "state.json")))

    def test_unknown_change(self):
        r, _ = self.call("rollback", "c-0099")
        self.assertFalse(r["ok"]) ; self.assertIn("unknown change", r["error"])

    def test_change_ids_increase(self):
        ids = [self.call("close_port", str(p), "tcp")[0]["change_id"] for p in (23, 21, 69)]
        self.assertEqual(ids, ["c-0001", "c-0002", "c-0003"])

    def test_state_file_is_private(self):
        self.call("close_port", "23", "tcp")
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.dir, "state.json")).st_mode), 0o600)


class Entry(unittest.TestCase):
    def run_helper(self, env_action, *args):
        env = {"PATH": os.environ.get("PATH", "")}
        if env_action is not None:
            env["SSH_ORIGINAL_COMMAND"] = env_action
        p = subprocess.run([sys.executable, "-I", HELPER, *args], capture_output=True, text=True, env=env, timeout=20)
        return json.loads(p.stdout), p.returncode

    def test_interactive_login_refused(self):
        r, rc = self.run_helper(None)
        self.assertFalse(r["ok"]) ; self.assertIn("interactive", r["error"])

    def test_bad_action_refused_before_sudo(self):
        for bad in ["id", "list_findings; id", "close_port 22 tcp", "list_findings\nid"]:
            r, rc = self.run_helper(bad)
            self.assertFalse(r["ok"]) ; self.assertIn("refused", r["error"]) ; self.assertEqual(rc, 1)

    def test_check_mode(self):
        r, rc = self.run_helper(None, "--check", "close_port 23 tcp") ; self.assertTrue(r["valid"]) and self.assertEqual(rc, 0)
        r, rc = self.run_helper(None, "--check", "close_port 22 tcp") ; self.assertFalse(r["valid"]) ; self.assertEqual(rc, 1)

    def test_root_modes_refuse_non_root(self):
        if os.geteuid() == 0:
            self.skipTest("running as root")
        for flag in ("--root-stdin", "--restore"):
            r, rc = self.run_helper(None, flag)
            self.assertFalse(r["ok"]) ; self.assertIn("root", r["error"])

    def test_no_shell_used(self):
        import ast
        with open(HELPER) as f:
            tree = ast.parse(f.read())
        banned_calls = {"system", "popen", "eval", "exec", "getoutput", "getstatusoutput", "spawnl", "spawnlp"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
                self.assertNotIn(fn, banned_calls, "banned call %s at line %d" % (fn, node.lineno))
                for kw in node.keywords:
                    if kw.arg == "shell":
                        self.assertIsInstance(kw.value, ast.Constant) ; self.assertIs(kw.value.value, False)
        imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        self.assertTrue(imported <= {"fcntl", "grp", "json", "os", "pwd", "re", "shutil", "stat", "subprocess", "sys", "time", "syslog"}, imported)   # standard library only



# ----------------------------------------------------------------------------------------------- folder and file access
ROOT = "/srv/cyberchowki-share"


class AclDry(Dry):
    """acl-get, acl-set, acl-undo, list-dir against the fake PC (nothing is executed)."""

    def call(self, *action, fake=None):
        if fake:                                                       # a new fake PC means a fresh scenario: the saved fake state of earlier calls is dropped
            try:
                os.remove(os.path.join(self.dir, "fake_system.json"))
            except OSError:
                pass
        return super().call(*action, fake=fake)

    def fake_file(self, **kw):
        path = os.path.join(self.dir, "fake_in.json")
        with open(path, "w") as f:
            json.dump(kw, f)
        return path

    def state(self):
        with open(os.path.join(self.dir, "state.json")) as f:
            return json.load(f)

    def entry(self, r, group):
        for e in r["entries"]:
            if e["kind"] == "group" and e["name"] == group and not e["default"]:
                return e["perms"]
        return None

    def test_shared_cases(self):
        n = 0
        with open(ACL_CASES) as f:
            for ln in f:
                ln = ln.rstrip("\n")
                if not ln or ln.startswith("#"):
                    continue
                n += 1
                action = decode(ln[2:])
                try:
                    H.parse_action(action)
                    ok = True
                except H.ActionError:
                    ok = False
                self.assertEqual(ok, ln[0] == "V", "grammar disagrees on %r" % action)
        self.assertGreater(n, 100)

    def test_list_dir(self):
        r, rc = self.call("list-dir", ROOT)
        self.assertEqual(rc, 0) ; self.assertTrue(r["ok"])
        names = [(e["name"], e["type"]) for e in r["entries"]]
        self.assertEqual(names, [("reports", "dir"), ("notes.txt", "file"), ("shortcut", "link")])       # folders first, links shown but never followed
        self.assertFalse(r["truncated"]) ; self.assertEqual(r["skipped"], 0)
        r, _ = self.call("list-dir", ROOT + "/reports/archive")
        self.assertEqual([e["name"] for e in r["entries"]], ["old.txt"])
        for bad, why in [(ROOT + "/notes.txt", "file"), (ROOT + "/nope", "does not exist"), (ROOT + "/shortcut", "symlink"), ("/srv", "not inside"), ("/tmp", "not inside")]:
            r, rc = self.call("list-dir", bad)
            self.assertFalse(r["ok"], bad) ; self.assertIn(why, r["error"], bad)

    def test_list_dir_is_capped_and_skips_odd_names(self):
        tree = {ROOT: {"type": "dir", "mode": "750"}}
        for i in range(250):
            tree["%s/f%03d.txt" % (ROOT, i)] = {"type": "file", "mode": "640", "size": 1}
        tree[ROOT + "/bad name"] = {"type": "file", "mode": "640"}
        tree[ROOT + "/semi;colon"] = {"type": "file", "mode": "640"}
        r, _ = self.call("list-dir", ROOT, fake=self.fake_file(tree=tree))
        self.assertEqual(len(r["entries"]), H.ACL_LIST_MAX) ; self.assertTrue(r["truncated"]) ; self.assertEqual(r["skipped"], 2)

    def test_acl_get(self):
        r, _ = self.call("acl-get", ROOT + "/reports")
        self.assertTrue(r["ok"]) ; self.assertEqual((r["type"], r["owner"], r["group"], r["mode"], r["method"]), ("dir", "root", "root", "770", "getfacl"))
        self.assertEqual([(e["kind"], e["perms"]) for e in r["entries"]], [("user", "rwx"), ("group", "rwx"), ("other", "---")])
        r, _ = self.call("acl-get", ROOT + "/reports/q1.txt", fake=self.fake_file(setfacl=False))
        self.assertEqual(r["method"], "stat")
        self.assertEqual([(e["kind"], e["perms"]) for e in r["entries"]], [("user", "rw-"), ("group", "r--"), ("other", "---")])
        for bad, why in [(ROOT + "/shortcut", "symlink"), (ROOT + "/shortcut/x", "symlink"), (ROOT + "/missing", "does not exist"), ("/srv/other", "not inside"), ("/srv", "not inside")]:
            tree = dict(H.DrySystem.DEFAULT["tree"]); tree[ROOT + "/shortcut/x"] = {"type": "file", "mode": "600"}
            r, _ = self.call("acl-get", bad, fake=self.fake_file(tree=tree))
            self.assertFalse(r["ok"], bad) ; self.assertIn(why, r["error"], bad)

    def test_reads_never_change_state(self):
        self.call("acl-get", ROOT) ; self.call("list-dir", ROOT)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "state.json")))

    def test_set_get_undo_single_file(self):
        f = ROOT + "/reports/q1.txt"
        r, rc = self.call("acl-set", f, "cc_sales", "r--", "member", "sara")
        self.assertEqual(rc, 0) ; self.assertTrue(r["ok"], r)
        self.assertEqual((r["previous"], r["current"], r["method"], r["membership"], r["created_group"], r["items"]), ("cc_sales: no access", "cc_sales: read", "setfacl", "added", True, 1))
        self.assertIn("groupadd cc_sales", r["would"]) ; self.assertIn("usermod -aG cc_sales sara", r["would"])
        g, _ = self.call("acl-get", f)
        self.assertEqual(self.entry(g, "cc_sales"), "r--") ; self.assertEqual([e["perms"] for e in g["entries"] if e["kind"] == "other"], ["---"])      # others: nothing
        r2, _ = self.call("acl-set", f, "cc_sales", "rw-", "member", "sara")
        self.assertEqual((r2["previous"], r2["current"], r2["membership"], r2["created_group"]), ("cc_sales: read", "cc_sales: read+write", "already", False))
        self.assertEqual(self.entry(self.call("acl-get", f)[0], "cc_sales"), "rw-")
        u, _ = self.call("acl-undo", r2["change_id"])
        self.assertTrue(u["ok"]) ; self.assertEqual(self.entry(self.call("acl-get", f)[0], "cc_sales"), "r--")
        u, _ = self.call("acl-undo", r["change_id"])
        self.assertTrue(u["ok"]) ; self.assertIsNone(self.entry(self.call("acl-get", f)[0], "cc_sales"))                                  # back to exactly where it started
        g = self.call("acl-get", f)[0]
        self.assertEqual([(e["kind"], e["perms"]) for e in g["entries"]], [("user", "rw-"), ("group", "r--"), ("other", "---")])
        u, _ = self.call("acl-undo", r["change_id"])
        self.assertFalse(u["ok"]) ; self.assertIn("already", u["error"])

    def test_no_access_removes_the_group_entry(self):
        f = ROOT + "/notes.txt"
        self.call("acl-set", f, "cc_sales", "rw-")
        r, _ = self.call("acl-set", f, "cc_sales", "---")
        self.assertTrue(r["ok"]) ; self.assertEqual(r["current"], "cc_sales: no access") ; self.assertIsNone(self.entry(self.call("acl-get", f)[0], "cc_sales"))

    def test_recursive_applies_to_everything_inside_but_never_to_links(self):
        tree = dict(H.DrySystem.DEFAULT["tree"]); tree[ROOT + "/reports/ln"] = {"type": "link", "target": "/etc/passwd"}; tree[ROOT + "/reports/sock"] = {"type": "other"}
        fk = self.fake_file(tree=tree)
        r, _ = self.call("acl-set", ROOT + "/reports", "cc_sales", "r-x", "recursive", fake=fk)
        self.assertTrue(r["ok"], r) ; self.assertEqual(r["items"], 4) ; self.assertEqual(r["current"], "cc_sales: read+execute (recursive)")           # reports, q1.txt, archive, old.txt
        for p in ("/reports", "/reports/q1.txt", "/reports/archive", "/reports/archive/old.txt"):
            self.assertEqual(self.entry(self.call("acl-get", ROOT + p)[0], "cc_sales"), "r-x", p)
        self.assertIsNone(self.entry(self.call("acl-get", ROOT + "/notes.txt")[0], "cc_sales"))                                                    # outside the folder: untouched
        d = self.call("acl-get", ROOT + "/reports/archive")[0]
        self.assertTrue(any(e["kind"] == "group" and e["name"] == "cc_sales" and e["default"] for e in d["entries"]))                              # new files inside inherit it
        f = self.call("acl-get", ROOT + "/reports/q1.txt")[0]
        self.assertFalse(any(e["default"] for e in f["entries"]))                                                                                   # files have no default ACL
        self.assertFalse(any("/reports/ln" in w or "/reports/sock" in w for w in r["would"]))                                                      # links and special files were never touched
        u, _ = self.call("acl-undo", r["change_id"])
        self.assertTrue(u["ok"]) ; self.assertEqual(u["items"], 4)
        for p in ("/reports", "/reports/q1.txt", "/reports/archive", "/reports/archive/old.txt"):
            self.assertIsNone(self.entry(self.call("acl-get", ROOT + p)[0], "cc_sales"), p)
            self.assertFalse(any(e["default"] for e in self.call("acl-get", ROOT + p)[0]["entries"]), p)
        r, _ = self.call("acl-set", ROOT + "/notes.txt", "cc_sales", "r--", "recursive")
        self.assertFalse(r["ok"]) ; self.assertIn("needs a folder", r["error"])

    def test_recursive_is_capped(self):
        tree = {ROOT: {"type": "dir", "mode": "750"}}
        for i in range(H.ACL_MAX_ITEMS + 5):
            tree["%s/f%04d" % (ROOT, i)] = {"type": "file", "mode": "640"}
        before = os.path.exists(os.path.join(self.dir, "state.json"))
        r, _ = self.call("acl-set", ROOT, "cc_sales", "r--", "recursive", fake=self.fake_file(tree=tree))
        self.assertFalse(r["ok"]) ; self.assertIn("too many items", r["error"]) ; self.assertEqual(before, os.path.exists(os.path.join(self.dir, "state.json")))

    def test_members_only_normal_accounts(self):
        for user, why in [("daemon", "system account"), ("root", "system account"), ("ghost", "does not exist")]:
            r, _ = self.call("acl-set", ROOT + "/notes.txt", "cc_sales", "r--", "member", user)
            self.assertFalse(r["ok"], user) ; self.assertIn(why, r["error"], user)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "state.json")))                                                                     # nothing happened, nothing recorded

    def test_member_add_refuses_other_groups(self):
        s = H.DrySystem(self.dir)
        with self.assertRaises(H.ActionError):
            s.member_add("sara", "sudo")
        with self.assertRaises(H.ActionError):
            H.RealSystem().member_add("sara", "docker")

    def test_without_setfacl_falls_back_to_chgrp_and_chmod_and_says_so(self):
        fk = self.fake_file(setfacl=False)
        f = ROOT + "/reports/q1.txt"
        r, _ = self.call("acl-set", f, "cc_sales", "rw-", fake=fk)
        self.assertTrue(r["ok"], r) ; self.assertEqual(r["method"], "chgrp+chmod") ; self.assertIn("setfacl is not installed", r["note"])
        self.assertTrue(any(w.startswith("chgrp cc_sales") for w in r["would"]))
        g = self.call("acl-get", f)[0]
        self.assertEqual((g["group"], g["mode"]), ("cc_sales", "660"))                                                  # owner bits kept (6), group rw- (6), others 0
        u, _ = self.call("acl-undo", r["change_id"])
        self.assertTrue(u["ok"])
        g = self.call("acl-get", f)[0]
        self.assertEqual((g["group"], g["mode"]), ("root", "640"))

    def test_refusals_never_touch_state_or_system(self):
        bad = [("acl-set", "/etc/passwd", "cc_sales", "rw-"), ("acl-set", ROOT + "/../etc", "cc_sales", "rw-"), ("acl-set", ROOT + "/shortcut", "cc_sales", "rw-"),
               ("acl-set", ROOT + "/notes.txt", "root", "rwx"), ("acl-set", ROOT + "/notes.txt", "cc_sales", "rwxx"), ("acl-set", "/srv/elsewhere", "cc_sales", "r--"),
               ("acl-set", ROOT + "/notes.txt;id", "cc_sales", "r--"), ("acl-set", ROOT, "cc_sales", "r--", "recursive;id"), ("acl-undo", "c-9999"), ("acl-undo", "../c-0001")]
        for a in bad:
            r, rc = self.call(*a)
            self.assertFalse(r["ok"], a) ; self.assertEqual(rc, 1) ; self.assertNotIn("would", r if "refused" in r.get("error", "") else {}, a)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "state.json")))

    def test_undo_is_only_for_acl_changes(self):
        c, _ = self.call("close_port", "23", "tcp")
        r, _ = self.call("acl-undo", c["change_id"])
        self.assertFalse(r["ok"]) ; self.assertIn("not a folder access change", r["error"])
        a, _ = self.call("acl-set", ROOT + "/notes.txt", "cc_sales", "r--")
        r, _ = self.call("rollback", a["change_id"])                                                                      # the old rollback refuses acl changes: acl-undo is the way
        self.assertFalse(r["ok"]) ; self.assertIn("cannot be rolled back", r["error"])

    def test_undo_skips_items_that_moved_out_of_the_root(self):
        r, _ = self.call("acl-set", ROOT + "/reports", "cc_sales", "r--", "recursive")
        fs = os.path.join(self.dir, "fake_system.json")
        with open(fs) as f:
            data = json.load(f)
        del data["tree"][ROOT + "/reports/archive/old.txt"]                                                    # an item vanished after the change
        with open(fs, "w") as f:
            json.dump(data, f)
        u, _ = self.call("acl-undo", r["change_id"])
        self.assertTrue(u["ok"]) ; self.assertEqual((u["items"], u["skipped"]), (3, 1)) ; self.assertIn("skipped", u["note"])

    def test_extra_roots_come_from_the_pc_never_from_the_console(self):
        tree = dict(H.DrySystem.DEFAULT["tree"]); tree["/srv/extra"] = {"type": "dir", "mode": "750"}; tree["/srv/extra/a.txt"] = {"type": "file", "mode": "640"}
        r, _ = self.call("list-dir", "/srv/extra", fake=self.fake_file(tree=tree))
        self.assertFalse(r["ok"]) ; self.assertIn("not inside a managed", r["error"])                                       # not a root until the PC's own list says so
        r, _ = self.call("list-dir", "/srv/extra", fake=self.fake_file(tree=tree, acl_roots=["/srv/extra"]))
        self.assertTrue(r["ok"])
        for badroot in ["/", "/etc", "/var", "/var/lib", "/home", "/home/sara", "/usr/local/bin", "/var/lib/cyberchowki-helper", "/root", "relative"]:
            self.assertFalse(H.acl_root_valid(badroot), badroot)
        for goodroot in ["/srv/cyberchowki-share", "/srv/extra", "/data/shares", "/home/shared", "/opt/share"]:
            self.assertTrue(H.acl_root_valid(goodroot), goodroot)
        t2 = dict(tree); t2["/etc"] = {"type": "dir", "mode": "755"}
        r, _ = self.call("list-dir", "/etc", fake=self.fake_file(tree=t2, acl_roots=["/etc", "/"]))                          # a bad root in the PC's list is ignored, and the path is refused anyway
        self.assertFalse(r["ok"])

    def test_depth_limit(self):
        deep = ROOT + "".join("/d%d" % i for i in range(H.ACL_MAX_DEPTH + 1))
        tree = dict(H.DrySystem.DEFAULT["tree"]); cur = ROOT
        for i in range(H.ACL_MAX_DEPTH + 1):
            cur += "/d%d" % i; tree[cur] = {"type": "dir", "mode": "750"}
        r, _ = self.call("list-dir", deep, fake=self.fake_file(tree=tree))
        self.assertFalse(r["ok"]) ; self.assertIn("too deep", r["error"])

    def test_check_root_option(self):
        for root, valid in [("/srv/cyberchowki-share", True), ("/srv/data", True), ("/", False), ("/etc", False), ("/var/lib/cyberchowki-agent", False), ("/home/sara", False), ("/srv/a;b", False)]:
            r, rc = self.run_helper(None, "--check-root", root)
            self.assertEqual(r["valid"], valid, root) ; self.assertEqual(rc, 0 if valid else 1)

    def run_helper(self, env, *args):
        p = subprocess.run([sys.executable, "-I", HELPER] + list(args), capture_output=True, text=True, timeout=20)
        return json.loads(p.stdout), p.returncode


class AclReal(unittest.TestCase):
    """The same code on the REAL file system inside a temporary folder: symlinks, listing, modes, and (when installed) a real setfacl round trip. No root needed."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="cc_acl_"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = os.path.join(self.tmp, "share")
        os.makedirs(os.path.join(self.root, "sub"))
        with open(os.path.join(self.root, "a.txt"), "w") as f:
            f.write("a")
        with open(os.path.join(self.root, "sub", "b.txt"), "w") as f:
            f.write("b")
        os.symlink("/etc", os.path.join(self.root, "link_to_etc"))
        os.symlink(os.path.join(self.root, "a.txt"), os.path.join(self.root, "link_to_a"))
        self.outside = os.path.join(self.tmp, "outside"); os.makedirs(self.outside)
        os.symlink(self.outside, os.path.join(self.root, "sub", "escape"))
        root = self.root

        class Sys(H.RealSystem):
            def acl_roots(self):
                return [root]

            def group_exists(self, name):
                return True
        self.sys = Sys()

    def test_symlinks_are_refused_everywhere(self):
        for p in ("link_to_etc", "link_to_a", "sub/escape", "sub/escape/x"):
            with self.assertRaises(H.ActionError, msg=p):
                H.acl_target(self.sys, os.path.join(self.root, p))
        self.assertEqual(H.acl_target(self.sys, os.path.join(self.root, "a.txt")), (self.root, "file"))
        self.assertEqual(H.acl_target(self.sys, os.path.join(self.root, "sub")), (self.root, "dir"))
        with self.assertRaises(H.ActionError):
            H.acl_target(self.sys, self.outside)                                                         # real folder, but outside the managed root
        with self.assertRaises(H.ActionError):
            H.acl_target(self.sys, self.root + "/nope")

    def test_listing_shows_links_but_marks_them(self):
        r = H.act_list_dir(self.sys, None, self.root)
        self.assertTrue(r["ok"])
        self.assertEqual({e["name"]: e["type"] for e in r["entries"]}, {"sub": "dir", "a.txt": "file", "link_to_etc": "link", "link_to_a": "link"})
        self.assertEqual(r["entries"][0]["name"], "sub")                                                 # folders first
        self.assertFalse(H.act_list_dir(self.sys, None, os.path.join(self.root, "link_to_etc"))["ok"])

    def test_walk_never_follows_links(self):
        items = H.acl_walk(self.sys, self.root, "dir")
        paths = sorted(p for p, _ in items)
        self.assertEqual(paths, sorted([self.root, self.root + "/a.txt", self.root + "/sub", self.root + "/sub/b.txt"]))

    def test_fallback_mode_change_on_real_files(self):
        import grp as _grp
        me = _grp.getgrgid(os.getgid()).gr_name
        f = os.path.join(self.root, "a.txt"); os.chmod(f, 0o644)
        self.sys.mode_apply(f, me, "rw-")
        self.assertEqual(stat.S_IMODE(os.stat(f).st_mode), 0o660)
        self.sys.mode_restore(f, "644", me)
        self.assertEqual(stat.S_IMODE(os.stat(f).st_mode), 0o644)
        with self.assertRaises(OSError):
            self.sys.mode_apply(os.path.join(self.root, "link_to_a"), me, "rw-")                         # O_NOFOLLOW: a link is never changed

    @unittest.skipUnless(shutil.which("setfacl") and shutil.which("getfacl"), "setfacl/getfacl not installed")
    def test_real_setfacl_round_trip(self):
        import grp as _grp
        me = _grp.getgrgid(os.getgid()).gr_name
        f = os.path.join(self.root, "a.txt"); os.chmod(f, 0o640)
        before = self.sys.acl_entries(f)
        try:
            self.sys.acl_apply(f, me, "rw-", False)
        except H.ActionError as e:
            self.skipTest("the file system here does not support ACLs: %s" % e)
        after = self.sys.acl_entries(f)
        self.assertTrue(any(e["kind"] == "group" and e["name"] == me and e["perms"] == "rw-" for e in after))
        self.assertTrue(all(e["perms"] == "---" for e in after if e["kind"] == "other"))
        self.sys.acl_restore(f, before)
        self.assertEqual(self.sys.acl_entries(f), before)                                                 # exactly the old ACL again



FAKE_UFW = os.path.join(HERE, "..", "tests", "fixtures", "fake_ufw")


class UfwFixture(unittest.TestCase):
    """Close port / Reopen port against a fake ufw program (real command lines and real 'ufw status numbered' parsing; no nft, no root)."""

    class Sys(H.RealSystem):
        def nft_apply(self, closed):
            return True, ""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="cc_ufw_")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.bin = os.path.join(self.dir, "bin")
        os.makedirs(self.bin)
        shutil.copy(FAKE_UFW, os.path.join(self.bin, "ufw"))
        self.state_file = os.path.join(self.dir, "ufw.json")
        self.log = os.path.join(self.dir, "ufw.log")
        old = dict(os.environ)
        self.addCleanup(lambda: (os.environ.clear(), os.environ.update(old)))
        os.environ["PATH"] = self.bin + os.pathsep + os.environ["PATH"]
        os.environ["FAKE_UFW_STATE"] = self.state_file
        os.environ["FAKE_UFW_LOG"] = self.log

    def rules(self, active=True, ipv6=True, rules=None):
        default = [("22/tcp", "192.168.100.10", False, "cyberchowki-console-ssh"), ("80/tcp", "Anywhere", False, ""), ("80/tcp", "Anywhere", True, ""),
                   ("8080/tcp", "Anywhere", False, "my web"), ("8080/tcp", "Anywhere", True, "my web"), ("23/tcp", "Anywhere", False, ""), ("23/tcp", "Anywhere", True, ""),
                   ("5353/udp", "Anywhere", False, ""), ("5353/udp", "Anywhere", True, ""), ("443", "Anywhere", False, ""), ("8080/udp", "Anywhere", False, "")]
        rs = [{"to": t, "action": "ALLOW IN", "src": s, "comment": c, "v6": v6} for t, s, v6, c in (rules or default)]
        self.write_json({"active": active, "ipv6": ipv6, "rules": rs})

    def read_json(self):
        with open(self.state_file) as f:
            return json.load(f)

    def write_json(self, obj):
        with open(self.state_file, "w") as f:
            json.dump(obj, f)

    def current(self):
        return [(r["to"] + (" v6" if r["v6"] else ""), r["src"], r["comment"]) for r in self.read_json()["rules"]]

    def names(self):
        return sorted(t for t, _, _ in self.current())

    def state(self):
        st = H.State(self.dir, True)
        self.addCleanup(lambda: None if st.lock.closed else st.close())
        return st

    def close(self, st, port, proto):
        return H.act_close_open_port(self.Sys(), st, "close_port", port, proto)

    def reopen(self, st, port, proto):
        return H.act_close_open_port(self.Sys(), st, "open_port", port, proto)

    def test_parser_reads_real_format(self):
        self.rules()
        rs = self.Sys().ufw_rules()
        self.assertEqual(len(rs), 10)                                   # "443" (no protocol) is not an exact PORT/PROTO rule
        r8 = [r for r in rs if r["port"] == 8080 and r["proto"] == "tcp"]
        self.assertEqual(sorted(r["v6"] for r in r8), [False, True]); self.assertEqual({r["comment"] for r in r8}, {"my web"})
        ssh = [r for r in rs if r["port"] == 22][0]
        self.assertEqual((ssh["src"], ssh["comment"]), ("192.168.100.10", "cyberchowki-console-ssh"))

    def test_close_removes_v4_and_v6_and_nothing_else(self):
        self.rules()
        st = self.state()
        r = self.close(st, 8080, "tcp")
        self.assertTrue(r["ok"]); self.assertIn("also removed ufw allow 8080/tcp (IPv4 and IPv6)", r["note"])
        self.assertEqual(r.get("ufw"), "removed")                         # NEXT_TASK_14: a field the Console reads, not only a sentence
        self.assertNotIn("8080/tcp", self.names())
        self.assertEqual(len(self.current()), 9)                          # exactly the two rules for 8080/tcp are gone
        for keep in ("80/tcp", "23/tcp", "5353/udp", "8080/udp", "443", "22/tcp"):
            self.assertIn(keep, self.names())                             # other ports, the other protocol, a protocol-less rule and the SSH rule stay
        self.assertEqual(len(st.data["ufw_removed"]["8080/tcp"]), 2)

    def test_reopen_restores_both_with_comment(self):
        self.rules()
        st = self.state()
        self.close(st, 8080, "tcp")
        r = self.reopen(st, 8080, "tcp")
        self.assertTrue(r["ok"]); self.assertIn("also restored ufw allow 8080/tcp (IPv4 and IPv6)", r["note"])
        self.assertEqual(r.get("ufw"), "restored")
        back = [c for c in self.current() if c[0].startswith("8080/tcp")]
        self.assertEqual(sorted(back), [("8080/tcp", "Anywhere", "my web"), ("8080/tcp v6", "Anywhere", "my web")])
        self.assertNotIn("8080/tcp", st.data.get("ufw_removed", {}))
        r = self.reopen(st, 8080, "tcp")                                   # reopening again: no second restore, no duplicate rule
        self.assertNotIn("ufw", r)
        self.assertEqual(len([c for c in self.current() if c[0].startswith("8080/tcp")]), 2)

    def test_restart_between_close_and_reopen(self):
        self.rules()
        st = self.state()
        self.close(st, 23, "tcp")
        st.save(); st.close()
        st2 = self.state()                                                 # a new process, state read from the root-only file
        self.assertEqual(len(st2.data["ufw_removed"]["23/tcp"]), 2)
        r = self.reopen(st2, 23, "tcp")
        self.assertIn("also restored ufw allow 23/tcp", r["note"])
        self.assertEqual(len([c for c in self.current() if c[0].startswith("23/tcp")]), 2)

    def test_udp_rules_v4_and_v6(self):
        self.rules()
        st = self.state()
        r = self.close(st, 5353, "udp")
        self.assertIn("also removed ufw allow 5353/udp (IPv4 and IPv6)", r["note"])
        self.assertNotIn("5353/udp", self.names()); self.assertIn("8080/udp", self.names())
        self.reopen(st, 5353, "udp")
        self.assertEqual(len([c for c in self.current() if c[0].startswith("5353/udp")]), 2)

    def test_ufw_inactive_or_missing_does_nothing(self):
        self.rules(active=False)
        st = self.state()
        r = self.close(st, 8080, "tcp")
        self.assertTrue(r["ok"] and "note" not in r and "ufw_removed" not in st.data)
        self.assertEqual(len(self.current()), 11)
        st.close()
        os.remove(os.path.join(self.bin, "ufw"))                           # ufw not installed
        st = self.state()
        r = self.close(st, 23, "tcp")
        self.assertTrue(r["ok"] and "note" not in r)
        r = self.reopen(st, 23, "tcp")
        self.assertTrue(r["ok"] and "note" not in r)

    def test_protected_rules_are_never_removed(self):
        self.rules()
        sysm = self.Sys(); st = self.state()
        self.assertEqual(H.ufw_remove(sysm, st, 22, "tcp"), "")
        self.assertEqual(H.ufw_remove(sysm, st, H.CONSOLE_PORT, "tcp"), "")
        self.assertIn("22/tcp", self.names())
        self.rules(rules=[("9000/tcp", "192.168.100.10", False, "cyberchowki-console-ssh"), ("9000/tcp", "Anywhere", False, "")])      # a rule carrying our comment on another port
        self.close(st, 9000, "tcp")
        self.assertEqual(self.current(), [("9000/tcp", "192.168.100.10", "cyberchowki-console-ssh")])
        with open(self.log) as f:                                           # and no other ufw command than status and delete was used
            used = {l.split()[0] if l.split()[0] != "--force" else l.split()[1] for l in f if l.strip()}
        self.assertTrue(used <= {"version", "status", "delete", "allow"})

    def test_specific_source_comes_back_with_its_source(self):
        self.rules(rules=[("3306/tcp", "192.168.100.50", False, "db from admin PC")])
        st = self.state()
        r = self.close(st, 3306, "tcp")
        self.assertIn("also removed ufw allow 3306/tcp (IPv4)", r["note"]); self.assertEqual(self.current(), [])
        self.reopen(st, 3306, "tcp")
        self.assertEqual(self.current(), [("3306/tcp", "192.168.100.50", "db from admin PC")])

    def test_rollback_of_close_restores_and_delete_failure_is_reported(self):
        self.rules()
        sysm = self.Sys(); st = self.state()
        r = H.act_close_open_port(sysm, st, "close_port", 8080, "tcp")
        rb = H.act_rollback(sysm, st, r["change_id"])
        self.assertTrue(rb["ok"] and "also restored ufw allow 8080/tcp" in rb["note"])
        self.assertEqual(len([c for c in self.current() if c[0].startswith("8080/tcp")]), 2)
        js = self.read_json(); js["fail_delete"] = True; self.write_json(js)
        r = self.close(st, 80, "tcp")
        self.assertTrue(r["ok"] and "WARNING" in r["note"] and "80/tcp" in r["note"])                     # the Console block is in place even if ufw would not delete

    def test_dry_run_fake_system(self):
        fake = os.path.join(self.dir, "fake.json")
        with open(fake, "w") as f:
            json.dump({"ufw": {"installed": True, "active": True, "rules": [{"to": "8080/tcp", "src": "Anywhere", "comment": ""}, {"to": "8080/tcp (v6)", "src": "Anywhere", "comment": ""}, {"to": "22/tcp", "src": "192.168.100.10", "comment": "cyberchowki-console-ssh"}]}}, f)
        def call(*action):
            p = subprocess.run([sys.executable, "-I", HELPER, "--dry-run", "--state-dir", self.dir, "--fake-system", fake, " ".join(action)], capture_output=True, text=True, timeout=20)
            return json.loads(p.stdout)
        r = call("close_port", "8080", "tcp")
        self.assertIn("also removed ufw allow 8080/tcp (IPv4 and IPv6)", r["note"])
        r = call("open_port", "8080", "tcp")
        self.assertIn("also restored ufw allow 8080/tcp (IPv4 and IPv6)", r["note"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
