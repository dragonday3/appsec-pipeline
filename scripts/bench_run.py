"""Run the benchmark tools on the targets and freeze the raw output.

  py -3.10 scripts/bench_run.py --run-id dev-1 --apps nodegoat,pygoat,webgoat
  py -3.10 scripts/bench_run.py --run-id heldout-1 --apps dvna

Writes benchmark/runs/<run-id>/<app>/<tool>.sarif and benchmark/runs/<run-id>/run.json (hashes, versions,
exit codes, validity). It prints no finding counts: validity is decided from exit codes, SARIF parsing and
tool versions only (PREREG.md), before anyone opens a finding. It refuses to start if the working tree is
dirty, if the installed tools or my rule files differ from tools.lock, or if a target is not at its pin."""
import argparse, hashlib, json, os, platform, re, subprocess, sys, time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import make_tools_lock as lock_tools  # noqa: E402

SEMGREP = ROOT / ".venv" / "Scripts" / "semgrep.exe"
CODEQL = lock_tools.CODEQL
DB_ROOT = Path(os.environ.get("APPSEC_DB_ROOT", lock_tools.TOOLS / "db"))
REGISTRY_PACK = Path(os.environ.get("APPSEC_REGISTRY_PACK", lock_tools.TOOLS / "registry" / "p-default.yaml"))
SUITES = {"code-scanning": "{pack}:codeql-suites/{lang}-code-scanning.qls",
          "security-extended": "{pack}:codeql-suites/{lang}-security-extended.qls"}
RAM = [1500]
SCRIPTS = ["scripts/bench_run.py", "scripts/make_tools_lock.py", "scripts/score.py", "scripts/fetch_targets.py"]


def sha256(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def git(*a, cwd=ROOT):
    return subprocess.run(["git", *a], cwd=cwd, capture_output=True, text=True, check=True).stdout.strip()


def pins():
    txt = (ROOT / "DATA" / "targets.yml").read_text(encoding="utf-8")
    return {k: v["commit"] for k, v in yaml.safe_load(txt)["targets"].items()}


def preflight(apps):
    lock = json.loads((ROOT / "tools.lock").read_text(encoding="utf-8"))
    now = lock_tools.current()
    problems = [f"{k}: lock {lock[k]!r} != installed {now[k]!r}"
                for k in ("semgrep_version", "codeql_cli", "codeql_packs", "own_rules") if lock[k] != now[k]]
    if not REGISTRY_PACK.exists() or sha256(REGISTRY_PACK) != lock["semgrep_registry_pack"]["sha256"]:
        problems.append("Semgrep registry pack missing or its sha256 differs from tools.lock")
    dirty = [l for l in git("status", "--porcelain").splitlines() if not l.startswith("?? benchmark/runs/")]
    if dirty:
        problems.append("working tree is dirty: " + "; ".join(dirty[:5]))
    for app in apps:
        d = ROOT / "targets" / app
        if not d.exists() or git("rev-parse", "HEAD", cwd=d) != pins()[app] or git("status", "--porcelain", cwd=d):
            problems.append(f"target {app} is missing, dirty or not at its pinned commit")
    if problems:
        sys.exit("preflight failed (not a run, nothing was scanned):\n  " + "\n  ".join(problems))
    return lock


def run(cmd, cwd, log):
    t0 = time.time()
    env = dict(os.environ, PYTHONUTF8="1")
    with open(log, "w", encoding="utf-8") as fh:
        r = subprocess.run(cmd, cwd=cwd, stdout=fh, stderr=subprocess.STDOUT, env=env)
    return r.returncode, round(time.time() - t0, 1)


def scrub_paths(s):
    """Replace the repo and tools directories (any slash style) in a command string."""
    for base, name in ((ROOT, "<repo>"), (lock_tools.TOOLS, "<tools>")):
        posix = base.resolve().as_posix()
        s = s.replace(posix, name).replace(posix.replace("/", chr(92)), name)
    return s


def sanitise(p):
    """Scrub tool output before it is committed: local home directory -> ~ , repo and tools paths -> <repo> and <tools>, and the value of any Stripe-style key quoted
    in a code snippet -> <prefix>_REDACTED (GitHub push protection blocks them, and they are training-app strings).
    Returns (sha256 before, sha256 after)."""
    raw = Path(p).read_bytes()
    user = re.escape(Path.home().name)
    sep = r"(?:\\\\|[/\\])+"  # JSON-escaped backslash pair, or / or \
    txt = re.sub(r"(file:///)?[A-Za-z]:" + sep + "Users" + sep + user + sep,
                 lambda m: (m.group(1) or "") + "~/", raw.decode("utf-8"))
    txt = re.sub(r"\b((?:sk|rk|pk)_(?:live|test))_[0-9A-Za-z]{8,}", r"\1_REDACTED", txt).encode("utf-8")
    for base, name in ((ROOT, "<repo>"), (lock_tools.TOOLS, "<tools>")):  # absolute paths of the repo and the tools dir
        posix = base.resolve().as_posix()
        txt = txt.replace(posix.encode(), name.encode()).replace(posix.replace("/", '\\\\').encode(), name.encode())
    Path(p).write_bytes(txt)
    return hashlib.sha256(raw).hexdigest(), hashlib.sha256(txt).hexdigest()


def sarif_ok(p):
    try:
        d = json.loads(Path(p).read_text(encoding="utf-8"))
        return isinstance(d.get("runs"), list) and len(d["runs"]) >= 1
    except (OSError, ValueError):
        return False


def make_db(app, cfg, run_id, logdir):
    db = DB_ROOT / f"{run_id}-{app}"
    cmd = [str(CODEQL), "database", "create", str(db), f"--language={cfg['language']}",
           f"--source-root={ROOT / 'targets' / app}", "--threads=1", f"--ram={RAM[0]}", "--overwrite"]
    if cfg.get("codeql_build_mode"):
        cmd.append(f"--build-mode={cfg['codeql_build_mode']}")
    rc, secs = run(cmd, ROOT, logdir / f"{app}-dbcreate.log")
    return db, rc, secs, cmd


def tool_cmd(tool, spec, app, cfg, db, out):
    if spec["kind"] == "semgrep":
        conf = str(REGISTRY_PACK) if spec["config"] == "registry_pack" else str(ROOT / "rules" / "semgrep")
        return [str(SEMGREP), "scan", "--config", conf, "--sarif", "--output", str(out),
                "--metrics=off", "--disable-version-check", "--quiet", "."], ROOT / "targets" / app
    if spec.get("config") == "own":
        target = str(ROOT / "rules" / "codeql" / "queries")
    else:
        lang = cfg["codeql_pack"].split("/")[1].split("-")[0]
        target = SUITES[spec["suite"]].format(pack=cfg["codeql_pack"], lang=lang)
    return [str(CODEQL), "database", "analyze", str(db), target, "--format=sarif-latest",
            f"--output={out}", "--threads=1", f"--ram={RAM[0]}"], ROOT


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-id")
    ap.add_argument("--apps")
    ap.add_argument("--sanitise", metavar="RUN_ID", help="scrub an existing run's SARIF and update run.json hashes, then exit")
    ap.add_argument("--ram", type=int, default=1500, help="CodeQL --ram in MB (registered value 1500)")
    ap.add_argument("--tools", help="comma list, default all applicable")
    a = ap.parse_args()
    if a.sanitise:
        d = ROOT / "benchmark" / "runs" / a.sanitise
        meta = json.loads((d / "run.json").read_text(encoding="utf-8"))
        for r in meta["results"]:
            r["cmd"] = scrub_paths(r.get("cmd", ""))
            if r.get("sarif_sha256") and (d / r["sarif"]).exists():
                first_raw = r.get("sarif_sha256_raw")  # keep the hash of the file exactly as the tool wrote it
                before, r["sarif_sha256"] = sanitise(d / r["sarif"])
                r["sarif_sha256_raw"] = first_raw or before
                r["sanitised"] = "home directory -> ~, repo and tools paths -> <repo> and <tools>, and Stripe-style key values -> REDACTED, applied before commit"
        (d / "run.json").write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8")
        print("sanitised", a.sanitise)
        return
    if not (a.run_id and a.apps):
        sys.exit("--run-id and --apps are required")
    RAM[0] = a.ram
    apps = a.apps.split(",")
    cfgall = yaml.safe_load((ROOT / "DATA" / "benchmark.yml").read_text(encoding="utf-8"))
    for app in apps:
        if app not in cfgall["apps"]:
            sys.exit(f"unknown app {app}")
    lock = preflight(apps)
    outdir = ROOT / "benchmark" / "runs" / a.run_id
    if outdir.exists():
        sys.exit(f"{outdir} exists: a run id is never reused")
    logdir = ROOT / "benchmark" / "logs" / a.run_id  # git-ignored
    outdir.mkdir(parents=True)
    logdir.mkdir(parents=True)
    wanted = set(a.tools.split(",")) if a.tools else None
    meta = {"run_id": a.run_id, "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "repo_commit": git("rev-parse", "HEAD"), "tools_lock_sha256": sha256(ROOT / "tools.lock"),
            "scripts_sha256": {s: sha256(ROOT / s) for s in SCRIPTS}, "own_rules_sha256": lock["own_rules"],
            "target_commits": {app: git("rev-parse", "HEAD", cwd=ROOT / "targets" / app) for app in apps},
            "platform": platform.platform(), "codeql_ram_mb": RAM[0], "results": []}
    for app in apps:
        cfg = cfgall["apps"][app]
        (outdir / app).mkdir()
        db = None
        for tool, spec in cfgall["tools"].items():
            if (wanted and tool not in wanted) or (spec.get("apps") and app not in spec["apps"]):
                continue
            rec = {"app": app, "tool": tool, "sarif": f"{app}/{tool}.sarif"}
            if spec["kind"] == "codeql" and db is None:
                db, rc, secs, cmd = make_db(app, cfg, a.run_id, logdir)
                meta["results"].append({"app": app, "tool": "codeql-dbcreate", "cmd": scrub_paths(" ".join(cmd[:4]) + " ..."),
                                        "exit": rc, "seconds": secs, "valid": rc == 0,
                                        "invalid_reason": None if rc == 0 else f"database create exit {rc}"})
                print(f"{app} database create: exit {rc}", flush=True)
                if rc:
                    db = False
            if spec["kind"] == "codeql" and db is False:
                rec.update({"exit": None, "valid": False, "invalid_reason": "no CodeQL database"})
                meta["results"].append(rec)
                continue
            out = outdir / app / f"{tool}.sarif"
            cmd, cwd = tool_cmd(tool, spec, app, cfg, db, out)
            rc, secs = run(cmd, cwd, logdir / f"{app}-{tool}.log")
            raw_sha = new_sha = None
            if out.exists():
                raw_sha, new_sha = sanitise(out)
            ok = out.exists() and sarif_ok(out)
            reason = None if rc == 0 and ok else ("exit %d" % rc if rc else "SARIF missing or unparsable")
            rec.update({"cmd": scrub_paths(" ".join(Path(c).name if os.sep in c else c for c in cmd)), "exit": rc,
                        "seconds": secs, "valid": rc == 0 and ok, "invalid_reason": reason,
                        "sarif_sha256": new_sha, "sarif_sha256_raw": raw_sha,
                        "sanitised": "home directory -> ~, repo and tools paths -> <repo> and <tools>, and Stripe-style key values -> REDACTED, applied before hashing"})
            meta["results"].append(rec)
            print(f"{app} {tool}: exit {rc}, valid={rec['valid']}", flush=True)
            (outdir / "run.json").write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8")
    meta["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    (outdir / "run.json").write_text(json.dumps(meta, indent=1) + "\n", encoding="utf-8")
    print("run.json written; invalid:", [f"{r['app']}/{r['tool']}" for r in meta["results"] if not r["valid"]] or "none")


if __name__ == "__main__":
    main()
