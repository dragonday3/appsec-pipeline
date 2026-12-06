"""Clone each target at its pinned commit into targets/ and verify the SHA.
Run: py -3.10 scripts/fetch_targets.py [name ...]"""
import re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TXT = (ROOT / "DATA" / "targets.yml").read_text(encoding="utf-8")
# minimal parse (no yaml dependency): name -> (repo, commit)
PINS = {m[0]: (m[1], m[2]) for m in re.findall(
    r"^  (\w+):\n    repo: (\S+)\n    commit: ([0-9a-f]{40})", TXT, re.M)}


def git(*a, cwd=None):
    r = subprocess.run(["git", *a], cwd=cwd, capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"git {' '.join(a)} failed: {r.stderr.strip()}")
    return r.stdout.strip()


def main(names):
    if len(PINS) != 4:
        sys.exit(f"expected 4 pins, parsed {len(PINS)}")
    for name in names or PINS:
        if name not in PINS:
            sys.exit(f"unknown target {name!r}; choose from {', '.join(PINS)}")
        repo, sha = PINS[name]
        d = ROOT / "targets" / name
        if not d.exists():
            d.parent.mkdir(exist_ok=True)
            git("clone", "--quiet", repo, str(d))
        elif git("status", "--porcelain", cwd=d):
            sys.exit(f"{name}: working tree is modified, refusing to continue")
        git("fetch", "--quiet", "origin", sha, cwd=d)
        git("checkout", "--quiet", "--detach", sha, cwd=d)
        got = git("rev-parse", "HEAD", cwd=d)
        if got != sha:
            sys.exit(f"{name}: expected {sha}, got {got}")
        print(f"{name}: OK {sha}")


if __name__ == "__main__":
    main(sys.argv[1:])
