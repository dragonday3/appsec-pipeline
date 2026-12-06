"""Fail if a tracked file contains a local drive path or a user-profile path.
Run: py -3.10 scripts/check_no_local_paths.py   (also a CI step)"""
import re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAT = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:(?:/|\\\\|\\(?![rntbfu\"'\\]))|Users[\\/]|(?<![\w.:/-])/home/[a-z]")
SKIP = {"scripts/check_no_local_paths.py"}  # holds the pattern itself


def selftest():
    for s in ("C:/x", "D:" + chr(92) + "x", "C:" + chr(92)*2 + "Users" + chr(92)*2 + "x", "see /home/bob/y"):
        assert PAT.search(s), s
    for s in ("https://example.org", "a:b", "x: y", "Documents/Users guide"):
        assert not PAT.search(s), s


def main():
    selftest()
    bad = []
    for rel in subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True,
                              check=True).stdout.split("\0"):
        if not rel or rel in SKIP or rel.endswith("package-lock.json"):
            continue
        try:
            text = (ROOT / rel).read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for m in PAT.finditer(text):
            bad.append(f"{rel}: ...{text[max(0, m.start() - 20):m.end() + 30]!r}")
            break
    if bad:
        sys.exit("local paths in tracked files:\n  " + "\n  ".join(bad))
    print("no local paths in tracked files")


if __name__ == "__main__":
    main()
