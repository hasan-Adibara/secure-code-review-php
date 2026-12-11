#!/usr/bin/env python3
# LAB-ONLY: reviews PHP fixture files you write yourself (in the lab). No
# execution of the reviewed code -- this is the "date the file, then predict
# its bugs" triage pass: file mtime and API vintage decide which bug classes
# to look for before any line is read.
#
# What it proves: PHP codebase age is computable from the API surface, and
# the vintage predicts the bug classes. The script classifies each file by
# era (pre-5.5 / 5.x transitional / modern), emits the era's expected bug
# list, and flags the include/upload sinks that decide severity.
#
# Expected output shape:
#   [era   ] fixture/legacy/db.php  pre-5.5 (mysql_*) -- expect SQLi by
#            concatenation, no parameterization anywhere
#   [era   ] fixture/lib/upload.php  transitional -- expect wrapper/file
#            include sinks; check the extension blocklist
#   [era   ] fixture/api/user.php  modern -- expect framework-escape bugs
#            (config, not code)
#   [summary] 3 files: 1 legacy, 1 transitional, 1 modern; read legacy first

import os
import re
import sys

ERAS = [
    ("pre-5.5", re.compile(r"\bmysql_(query|connect|real_escape_string)\b"),
     "expect SQLi by concatenation, no parameterization anywhere"),
    ("transitional", re.compile(
        r"\b(include|require)(_once)?\s*\(\s*\$|\bmove_uploaded_file\b"),
     "expect wrapper/include sinks; check the extension blocklist"),
    ("modern", re.compile(r"\b(pdo|PDO::|declare\(strict_types=1\))"),
     "expect framework-escape bugs (config, not code)"),
]
SINKS = [
    ("include-chain", re.compile(
        r"\b(include|require)(_once)?\s*\(\s*\$[\w\[\]'\"\->. ]+\s*\)")),
    ("upload-blocklist", re.compile(
        r"(ext|extension|allowed)\s*(==|!=|in_array)", re.I)),
    ("wrapper-probe", re.compile(r"php://(input|filter)|data://")),
]


def classify(text):
    for era, rx, note in ERAS:
        if rx.search(text):
            return era, note
    return "unknown", "no era signals -- read with both eras' checklists"


def scan_file(path):
    text = open(path, encoding="ascii").read()
    era, note = classify(text)
    print("[era   ] %s  %s -- %s" % (path, era, note))
    for kind, rx in SINKS:
        for m in rx.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            print("[sink  ] %s:%d  %s" % (path, line, kind))
    return era


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else "fixture"
    counts = {"pre-5.5": 0, "transitional": 0, "modern": 0, "unknown": 0}
    files = 0
    for dirpath, _dirs, names in os.walk(root):
        for name in sorted(names):
            if not name.endswith(".php"):
                continue
            files += 1
            era = scan_file(os.path.join(dirpath, name))
            counts[era] += 1
    print("[summary] %d files: %d legacy, %d transitional, %d modern"
          "; read legacy first" % (files, counts["pre-5.5"],
                                   counts["transitional"],
                                   counts["modern"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
