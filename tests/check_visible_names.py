#!/usr/bin/env python3 -I
"""The product name is spelled Chowki (with a w) everywhere (NEXT_TASK_15): text, identifiers, file names, accounts, units, tables.
This test fails on ANY 'choki' (any case) in the project files, except the few places that must name the OLD spelling:
the migration code that moves old installs, the cyberchoki-set-sender wrapper, the accepted old CYBERCHOKI_DEV variable, the tests of those, and the
'renamed from choki' notes. Each allowed file has a one-line reason below."""
import os, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {"build", ".git", "__pycache__", "design", "reports"}
ANY = re.compile(r"choki", re.I)
ALLOWED = {
    "console/core/legacy_names.h": "names the old config folder and the old CYBERCHOKI_DEV variable (migration)",
    "console/core/legacy_names.cpp": "moves the old config folder (sender files) to the new one",
    "console/tools/cyberchoki-set-sender": "wrapper kept for now: prints that the script was renamed and runs the new one",
    "userpc/setup-user-pc.sh": "migration of an older install on a monitored PC (old account, units, sudoers file, nft tables, ufw comment)",
    "docs/LIMITATIONS.md": "the 'renamed from choki' note",
    "tests/check_visible_names.py": "this file",
    "tests/console_tests.cpp": "tests of the migration code",
    "userpc/test_setup_migrate.py": "tests of the migration in the setup script",
    "userpc/cyberchowki-helper": "the old cyberchoki- unit prefix is kept on purpose so units of older installs stay protected",
    "core/validation.cpp": "the old cyberchoki- unit prefix is kept on purpose so units of older installs stay protected",
    "tests/ui_signin_tests.cpp": "the test checks that the wrong spelling is absent from the sign-in screens",
    "docs/EMAIL_SENDER.md": "tells the user the old script name and old folder after the rename",
}
bad = []
for d, dirs, files in os.walk(ROOT):
    dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
    for f in files:
        path = os.path.join(d, f); rel = os.path.relpath(path, ROOT)
        if f.startswith("NEXT_TASK") or f.endswith((".pyc", ".pdf", ".png", ".jpg")) or f in ("CLAUDE.md",): continue
        if rel.startswith(".git"): continue
        try: txt = open(path, encoding="utf-8").read()
        except Exception: continue
        if ANY.search(rel) and rel not in ALLOWED: bad.append("%s: the file name has the old spelling" % rel)
        if rel in ALLOWED: continue
        for n, line in enumerate(txt.split("\n"), 1):
            if ANY.search(line): bad.append("%s:%d: %s" % (rel, n, line.strip()[:120]))
# the window title and the report header must contain the right spelling
need = {"console/ui/main_window.cpp": "Cyber Chowki Admin Console", "console/core/report_doc.cpp": "Cyber Chowki Security Report"}
for f, t in need.items():
    if t not in open(os.path.join(ROOT, f), encoding="utf-8").read(): bad.append("%s: expected the text '%s'" % (f, t))
# credits: the group names are written in ONE header (console/ui/credits.h) and nowhere else in the sources; the group line is used by the login dialog only
GROUP = re.compile(r"Hamza|Yahya|Raffay")
for d, dirs, files in os.walk(os.path.join(ROOT, "console")):
    for f in files:
        if not f.endswith((".cpp", ".h", ".qss", ".qrc")): continue
        path = os.path.join(d, f); rel = os.path.relpath(path, ROOT)
        txt = open(path, encoding="utf-8", errors="replace").read()
        if GROUP.search(txt) and rel != "console/ui/credits.h": bad.append("%s: group names must only be written in console/ui/credits.h" % rel)
        if "kLoginGroupLine" in txt and rel not in ("console/ui/credits.h", "console/ui/login_dialog.cpp"): bad.append("%s: the group line may only be used on the login page" % rel)
if bad: print("\n".join(bad)); print("FAILED: %d wrong spellings" % len(bad)); sys.exit(1)
print("OK: no old 'choki' spelling outside the %d allowed migration files" % len(ALLOWED))
