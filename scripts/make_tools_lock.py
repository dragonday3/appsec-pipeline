"""Write tools.lock: tool versions, rule content pins and the sha256 of my own rule files.

Run: py -3.10 scripts/make_tools_lock.py --registry-pack PATH   (then commit tools.lock before any benchmark run)
bench_run.py refuses to run when the installed tools or my rule files differ from this lock."""
import argparse, hashlib, json, os, shutil, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = Path(os.environ.get("APPSEC_TOOLS", ROOT / "_tools"))  # git-ignored scratch for downloaded tools and databases
CODEQL = Path(os.environ.get("CODEQL") or shutil.which("codeql") or "codeql")
PACK_ROOT = Path.home() / ".codeql" / "packages" / "codeql"
PACKS = ["javascript-queries", "javascript-all", "python-queries", "java-queries"]
OWN_RULE_GLOBS = ["rules/semgrep/*.yaml", "rules/codeql/queries/*.ql", "rules/codeql/qlpack.yml",
                  "rules/codeql/codeql-pack.lock.yml"]


def sha256(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def sh(*a):
    return subprocess.run(a, capture_output=True, text=True, check=True).stdout.strip()


def pack_version(name):
    vs = sorted(d.name for d in (PACK_ROOT / name).iterdir() if d.is_dir())
    if len(vs) != 1:
        sys.exit(f"pack {name}: expected exactly one installed version, found {vs}")
    return vs[0]


def own_rule_hashes():
    out = {}
    for g in OWN_RULE_GLOBS:
        for p in sorted(ROOT.glob(g)):
            # normalise line endings so the hash is the same on every checkout
            out[p.relative_to(ROOT).as_posix()] = hashlib.sha256(p.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    return out


def current():
    semgrep = ROOT / ".venv" / "Scripts" / "semgrep.exe"
    return {
        "semgrep_version": sh(str(semgrep), "--version").splitlines()[-1].strip(),
        "codeql_cli": sh(str(CODEQL), "version", "--format=terse"),
        "codeql_packs": {f"codeql/{n}": pack_version(n) for n in PACKS},
        "own_rules": own_rule_hashes(),
    }


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry-pack", required=True, help="local copy of the fetched Semgrep default pack")
    a = ap.parse_args()
    pack = Path(a.registry_pack)
    lock = current()
    lock["semgrep_registry_pack"] = {
        "url": "https://semgrep.dev/c/p/default",
        "sha256": sha256(pack),
        "rules": pack.read_text(encoding="utf-8").count("\n- id: "),
        "note": "fetched once on the date in `fetched`; the file is not redistributed, only its hash is pinned",
        "fetched": "2026-12-07",
    }
    lock["sonarqube"] = "not run: about 2 GB of free RAM was available, below the margin the Community Build needs"
    (ROOT / "tools.lock").write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("wrote tools.lock")
