"""Merge-gate on SARIF: fail when a PR adds NEW high or critical findings.

  gate.py check    --sarif DIR --baseline FILE [--root .] [--require tool,tool]
  gate.py baseline --sarif DIR --out FILE      [--root .] [--require tool,tool]

A finding's fingerprint is sha256(tool | rule | file | text of the flagged line | message),
so it survives line-number drift but changes when the flagged code changes.
Severity: numeric `security-severity` (>=9 critical, >=7 high, >=4 medium) when the tool
gives one, else SARIF level (error=high, warning=medium, note=low).
The gate fails closed: a missing or unparsable SARIF, or a required tool that produced
no run, is an error, not a pass. Stdlib only. Run: py -3.10 scripts/gate.py ..."""
import argparse, hashlib, json, os, re, sys
from pathlib import Path
from urllib.parse import unquote

BLOCKING = {"high", "critical"}


def bucket(score, level):
    if score is not None:
        return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
    return {"error": "high", "warning": "medium"}.get(level or "warning", "low")


def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def norm_uri(uri, root):
    u = unquote(uri or "")
    u = re.sub(r"^file:/+", "/" if os.name != "nt" else "", u)
    p = Path(u)
    try:
        if p.is_absolute():
            u = str(p.resolve().relative_to(root.resolve()))
    except ValueError:
        pass
    return u.replace("\\", "/").removeprefix("./")


def line_text(root, uri, line):
    try:
        lines = (root / uri).read_text(encoding="utf-8", errors="replace").splitlines()
        return " ".join(lines[line - 1].split()) if line and 0 < line <= len(lines) else ""
    except OSError:
        return ""


def load(sarif_dir, root, require):
    files = sorted(Path(sarif_dir).rglob("*.sarif"))
    if not files:
        sys.exit(f"gate: no .sarif files under {sarif_dir} (failing closed)")
    found, tools = [], set()
    for f in files:
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
            runs = doc["runs"]
        except (OSError, ValueError, KeyError) as e:
            sys.exit(f"gate: cannot parse {f}: {e} (failing closed)")
        for run in runs:
            tool = run["tool"]["driver"]["name"]
            tools.add(tool.lower())
            rules = {r.get("id"): r for r in run["tool"]["driver"].get("rules", [])}
            for res in run.get("results", []):
                rid = res.get("ruleId") or "?"
                rule = rules.get(rid, {})
                score = num((res.get("properties") or {}).get("security-severity")) \
                    or num((rule.get("properties") or {}).get("security-severity"))
                level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level")
                locs = res.get("locations") or [{}]
                phys = locs[0].get("physicalLocation", {})
                uri = norm_uri(phys.get("artifactLocation", {}).get("uri"), root)
                line = phys.get("region", {}).get("startLine")
                msg = " ".join((res.get("message") or {}).get("text", "").split())[:200]
                key = "|".join([tool, rid, uri, line_text(root, uri, line), msg])
                found.append({"fp": hashlib.sha256(key.encode()).hexdigest(), "tool": tool, "rule": rid,
                              "file": uri, "line": line, "severity": bucket(score, level),
                              "suppressed": bool(res.get("suppressions"))})
    missing = [t for t in require if not any(t in have for have in tools)]
    if missing:
        sys.exit(f"gate: required tool(s) produced no SARIF run: {', '.join(missing)} (failing closed)")
    return found


def cmd_check(a):
    root = Path(a.root)
    base = json.loads(Path(a.baseline).read_text(encoding="utf-8"))["fingerprints"]
    found = load(a.sarif, root, a.require)
    new = [f for f in found if f["fp"] not in base]
    blocking = [f for f in new if f["severity"] in BLOCKING]
    gone = len(set(base) - {f["fp"] for f in found})
    out = [f"findings: {len(found)} total, {len(found) - len(new)} baselined, {len(new)} new, "
           f"{len(blocking)} new high/critical, {gone} baseline entries no longer reproduced, "
           f"{sum(f['suppressed'] for f in found)} suppressed in source"]
    for f in sorted(new, key=lambda f: (f["severity"] not in BLOCKING, f["tool"], f["file"])):
        out.append(f"  NEW {f['severity']:8} {f['tool']}: {f['rule']} {f['file']}:{f['line']}")
    out.append("GATE: FAIL" if blocking else "GATE: PASS")
    text = "\n".join(out)
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as fh:
            fh.write("### Security gate\n```\n" + text + "\n```\n")
    return 1 if blocking else 0


def cmd_baseline(a):
    found = load(a.sarif, Path(a.root), a.require)
    fps = {f["fp"]: {k: f[k] for k in ("tool", "rule", "file", "severity")} for f in found}
    Path(a.out).write_text(json.dumps({"fingerprints": dict(sorted(fps.items()))}, indent=1) + "\n",
                           encoding="utf-8")
    print(f"baseline: {len(fps)} findings written to {a.out}")
    return 0


def main(argv):
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, fn in (("check", cmd_check), ("baseline", cmd_baseline)):
        s = sub.add_parser(name)
        s.add_argument("--sarif", required=True)
        s.add_argument("--root", default=".")
        s.add_argument("--require", type=lambda v: [t.lower() for t in v.split(",") if t], default=[])
        s.add_argument("--baseline" if name == "check" else "--out", required=True)
        s.set_defaults(fn=fn)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
