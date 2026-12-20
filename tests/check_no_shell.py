#!/usr/bin/env python3 -I
"""S-9: no shell strings anywhere. Fails if the production sources call system(), popen(), a shell with -c, or start QProcess with one command string."""
import os, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATTERNS = [(re.compile(r"(?<![\w.:>])(system|popen|execl|execlp|execle|execvp|execv)\s*\("), "libc call that runs a shell or searches PATH"),
            (re.compile(r"""["'](/bin/)?(ba|z|da)?sh["']\s*,\s*["']-c["']|\bsh\s+-c\b|\bbash\s+-c\b"""), "shell -c"),
            (re.compile(r"QProcess::(start|execute|startDetached)\s*\(\s*(QString|\")"), "QProcess started from a single string"),
            (re.compile(r"\.start\s*\(\s*QString\s*\(.*\+"), "QProcess started from a built string")]
bad = []
for base in ("core", "console", "agent"):
    for d, _, files in os.walk(os.path.join(ROOT, base)):
        for f in files:
            if not f.endswith((".cpp", ".h")): continue
            p = os.path.join(d, f)
            for n, line in enumerate(open(p, encoding="utf-8", errors="replace"), 1):
                code = line.split("//")[0]
                for rx, why in PATTERNS:
                    if rx.search(code): bad.append("%s:%d: %s: %s" % (os.path.relpath(p, ROOT), n, why, line.strip()[:100]))
if bad: print("\n".join(bad)); print("FAILED"); sys.exit(1)
print("OK: no system()/popen()/shell -c/single-string QProcess in core, console, agent")
