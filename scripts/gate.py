"""Merge-gate on SARIF: fail when a PR adds NEW high or critical findings.

  gate.py check    --sarif DIR --baseline FILE [--root .] [--require tool,tool]
  gate.py baseline --sarif DIR --out FILE      [--root .] [--require tool,tool]

A finding's fingerprint is sha256(tool | rule | file | text of the flagged line | message | n),
where n numbers identical findings in file order, so a second copy of a baselined flaw is
still new. It survives line-number drift but changes when the flagged code changes. For
Trivy and OSV-Scanner (advisory data, not code) the line text and message are left out, so a
changed advisory text does not turn a baselined finding into a new one.
Severity: numeric `security-severity` (>=9 critical, >=7 high, >=4 medium) when the tool
gives one, else SARIF level (error=high, warning=medium, note=low). gitleaks sets neither,
so every gitleaks result is treated as high. Results the tool itself marks suppressed are
counted and reported but never block.
The gate fails closed: a missing or unparsable SARIF, or a required tool that produced
no run, is an error, not a pass. Stdlib only. Run: py -3.10 scripts/gate.py ..."""
import argparse, hashlib, json, os, re, sys
from pathlib import Path
from urllib.parse import unquote

BLOCKING = {"high", "critical"}
ADVISORY_TOOLS = ("trivy", "osv-scanner")  # fingerprint on rule + file only
ALWAYS_HIGH = ("gitleaks",)  # emits no level and no score


def bucket(score, level):
    if score is not None:
        return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
    return {"error": "high", "warning": "medium"}.get(level or "warning", "low")


def rule_ref(res, driver, exts):
    """The rule a result points at exactly: result.rule.index in the component named by rule.toolComponent.index
    (an index into tool.extensions), else ruleIndex in the driver. None when the pointer is absent or out of range."""
    ref = res.get("rule") or {}
    ci, ri = (ref.get("toolComponent") or {}).get("index"), ref.get("index", res.get("ruleIndex"))
    comp = driver if ci is None else (exts[ci] if isinstance(ci, int) and 0 <= ci < len(exts) else None)
    rules = (comp or {}).get("rules", [])
    rule = rules[ri] if isinstance(ri, int) and 0 <= ri < len(rules) else None
    return rule if rule and rule.get("id") == (res.get("ruleId") or ref.get("id")) else None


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
            # CodeQL keeps rule metadata (security-severity) in tool.extensions, one per query pack, not in the driver
            driver, exts = run["tool"]["driver"], run["tool"].get("extensions", [])
            rules = {r.get("id"): r for c in (driver, *exts) for r in c.get("rules", [])}
            for res in run.get("results", []):
                rid = res.get("ruleId") or "?"
                rule = rule_ref(res, driver, exts) or rules.get(rid, {})
                score = num((res.get("properties") or {}).get("security-severity"))
                if score is None:
                    score = num((rule.get("properties") or {}).get("security-severity"))
                level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level")
                if score is None and level is None and tool.lower() in ALWAYS_HIGH:
                    level = "error"
                locs = res.get("locations") or [{}]
                phys = locs[0].get("physicalLocation", {})
                uri = norm_uri(phys.get("artifactLocation", {}).get("uri"), root)
                line = phys.get("region", {}).get("startLine")
                msg = " ".join((res.get("message") or {}).get("text", "").split())[:200]
                advisory = tool.lower() in ADVISORY_TOOLS
                key = "|".join([tool, rid, uri] if advisory
                               else [tool, rid, uri, line_text(root, uri, line), msg])
                found.append({"key": key, "tool": tool, "rule": rid, "file": uri, "line": line,
                              "severity": bucket(score, level),
                              "suppressed": bool(res.get("suppressions"))})
    missing = [t for t in require if not any(t in have for have in tools)]
    if missing:
        sys.exit(f"gate: required tool(s) produced no SARIF run: {', '.join(missing)} (failing closed)")
    seen = {}
    for f in sorted(found, key=lambda f: (f["key"], f["file"], f["line"] or 0)):
        seen[f["key"]] = n = seen.get(f["key"], 0) + 1
        f["fp"] = hashlib.sha256(f"{f['key']}|{n}".encode()).hexdigest()
    return found


def cmd_check(a):
    root = Path(a.root)
    base = json.loads(Path(a.baseline).read_text(encoding="utf-8"))["fingerprints"]
    everything = load(a.sarif, root, a.require)
    suppressed = sum(f["suppressed"] for f in everything)
    found = [f for f in everything if not f["suppressed"]]
    new = [f for f in found if f["fp"] not in base]
    blocking = [f for f in new if f["severity"] in BLOCKING]
    gone = len(set(base) - {f["fp"] for f in found})
    out = [f"findings: {len(found)} total, {len(found) - len(new)} baselined, {len(new)} new, "
           f"{len(blocking)} new high/critical, {gone} baseline entries no longer reproduced, "
           f"{suppressed} suppressed by the tool (not gated)"]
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
    found = [f for f in load(a.sarif, Path(a.root), a.require) if not f["suppressed"]]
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
