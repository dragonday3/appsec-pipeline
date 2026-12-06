"""Score frozen benchmark output against ground truth with the matching rule in PREREG.md.

  py -3.10 scripts/score.py score --run benchmark/runs/dev-1 --app nodegoat [--triage FILE] [--out DIR]
  py -3.10 scripts/score.py pool  --run benchmark/runs/dev-1 --app nodegoat --out pooled.json

`score` writes <out>/<app>.json (all numbers) and prints a short table.
`pool` lists the unmatched, non-duplicate findings of all valid tools with the tool name removed,
so that they can be triaged blind. Stdlib plus PyYAML."""
import argparse, json, re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
CWE_RE = re.compile(r"cwe[-/]0*(\d+)", re.I)
GT_NAME = {"webgoat": "webgoat-subset"}


# ---------- loading ----------
def load_findings(path):
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    for run in doc["runs"]:
        comps = [run["tool"]["driver"], *run["tool"].get("extensions", [])]
        rules = {r["id"]: r for c in comps for r in c.get("rules", [])}
        for res in run.get("results", []):
            rid = res.get("ruleId") or (res.get("rule") or {}).get("id") or "?"
            tags = (rules.get(rid, {}).get("properties") or {}).get("tags", [])
            cwes = {int(m) for t in tags for m in CWE_RE.findall(t)}
            locs = res.get("locations") or []
            if not locs:
                continue
            phys = locs[0].get("physicalLocation", {})
            uri = (phys.get("artifactLocation") or {}).get("uri", "")
            uri = re.sub(r"^file:/+", "", uri).replace("\\", "/").removeprefix("./")
            out.append({"idx": len(out), "rule": rid, "file": uri,
                        "line": (phys.get("region") or {}).get("startLine") or 0, "cwes": cwes})
    return out


def in_scope(f, scope):
    return any(f["file"].startswith(p) for p in scope["include"]) and \
        not any(f["file"].startswith(p) for p in scope["exclude"])


def load_truth(app):
    gt = ROOT / "DATA" / "ground-truth"
    classes = {c["id"]: c for c in yaml.safe_load((gt / f"{GT_NAME.get(app, app)}.yml").read_text(encoding="utf-8"))["classes"]}
    flaws = yaml.safe_load((gt / f"{app}-locations.yml").read_text(encoding="utf-8"))["flaws"]
    for fl in flaws:
        cl = classes.get(fl["class"])
        fl["cweset"] = set(cl["cwe"]) if cl and cl.get("cwe") else {int(fl["cwe"])}
        fl["files"] = fl.get("files") or [fl["file"]]
    return classes, flaws


# ---------- matching ----------
def match(findings, flaws, tol, heldout):
    pairs = []
    for f in findings:
        for fl in flaws:
            if f["file"] in fl["files"] and f["cwes"] & fl["cweset"]:
                kind_rank = 0 if fl["kind"] == "documented" else 1
                if heldout:
                    pairs.append((0, 0, fl["id"], f["idx"], f, fl))
                else:
                    d = abs(f["line"] - fl["sink_line"])
                    if d <= tol:
                        pairs.append((d, kind_rank, fl["id"], f["idx"], f, fl))
    pairs.sort(key=lambda p: p[:4])
    used_f, used_fl, matched = set(), set(), {}
    for _, _, fid, idx, f, fl in pairs:
        if idx in used_f or fid in used_fl:
            continue
        used_f.add(idx)
        used_fl.add(fid)
        matched[fid] = f
    return matched


def classify(findings, flaws, tol, heldout):
    matched = match(findings, flaws, tol, heldout)
    mf = {f["idx"] for f in matched.values()}
    dup, rest = [], []
    for f in findings:
        if f["idx"] in mf:
            continue
        is_dup = any(m["file"] == f["file"] and abs(m["line"] - f["line"]) <= tol and
                     (not f["cwes"] or f["cwes"] & m["cwes"]) for m in matched.values())
        (dup if is_dup else rest).append(f)
    return matched, dup, rest


# ---------- scoring ----------
def score_tool(findings, classes, flaws, cfg, triage, heldout, review_only):
    tol = cfg["matching"]["line_tolerance"]
    matched, dup, rest = classify(findings, flaws, tol, heldout)
    doc = [fl for fl in flaws if fl["kind"] == "documented"]
    byid = {fl["id"]: fl for fl in flaws}
    tp = [fid for fid in matched if byid[fid]["kind"] == "documented"]
    extra_matched = [fid for fid in matched if byid[fid]["kind"] != "documented"]
    extra_tp = [fid for fid in extra_matched if byid[fid].get("verdict") == "TP"]
    triaged_tp = [f for f in rest if triage.get((f["file"], f["line"])) == "TP"]
    n = len(matched) + len(rest)
    num = len(tp) + len(extra_tp) + len(triaged_tp)
    per_class = {}
    for cid, cl in classes.items():
        d = [fl for fl in doc if fl["class"] == cid]
        if d:
            per_class[cid] = {"documented": len(d), "tp": sum(fl["id"] in matched for fl in d)}
    nocwe = sum(1 for f in rest if not f["cwes"])
    return {
        "documented": len(doc), "tp": len(tp), "fn": len(doc) - len(tp),
        "recall": round(len(tp) / len(doc), 3) if doc else None,
        "matched_extras": len(extra_matched), "extra_tp_review": len(extra_tp),
        "unmatched_nonduplicate": len(rest), "unmatched_without_cwe": nocwe,
        "extra_tp_triaged": len(triaged_tp), "triage_applied": bool(triage) and not review_only,
        "duplicates": len(dup), "nonduplicate_findings": n,
        "precision": round(num / n, 3) if n else None,
        "precision_is_lower_bound": review_only or not triage,
        "findings_per_tp": round((n + len(dup)) / len(tp), 2) if tp else None,
        "per_class_recall": per_class,
        "tp_ids": sorted(tp), "fn_ids": sorted(fl["id"] for fl in doc if fl["id"] not in matched),
    }


def run_info(run_dir):
    return json.loads((Path(run_dir) / "run.json").read_text(encoding="utf-8"))


def tools_for(run_dir, app):
    info = run_info(run_dir)
    return [r for r in info["results"] if r["app"] == app and r["tool"] != "codeql-dbcreate"]


def prepare(a):
    cfg = yaml.safe_load((ROOT / "DATA" / "benchmark.yml").read_text(encoding="utf-8"))
    scope = cfg["apps"][a.app]["scope"]
    classes, flaws = load_truth(a.app)
    return cfg, scope, classes, flaws, cfg["apps"][a.app]["role"] == "held-out", cfg["apps"][a.app]["role"] == "review-only"


def cmd_score(a):
    cfg, scope, classes, flaws, heldout, review_only = prepare(a)
    triage = {}
    if a.triage:
        triage = {(t["file"], t["line"]): t["verdict"] for t in yaml.safe_load(Path(a.triage).read_text(encoding="utf-8"))["triage"]}
    res = {"app": a.app, "run": Path(a.run).name, "role": cfg["apps"][a.app]["role"], "tools": {}}
    for r in tools_for(a.run, a.app):
        if not r["valid"]:
            res["tools"][r["tool"]] = {"INVALID": r["invalid_reason"]}
            continue
        fs = load_findings(Path(a.run) / r["sarif"])
        scoped = [f for f in fs if in_scope(f, scope)]
        out = score_tool(scoped, classes, flaws, cfg, triage, heldout, review_only)
        out["findings_total"], out["out_of_scope"] = len(fs), len(fs) - len(scoped)
        res["tools"][r["tool"]] = out
    outdir = Path(a.out)
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / f"{a.app}.json").write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8")
    print(f"{a.app} ({res['role']}), run {res['run']}")
    for t, o in res["tools"].items():
        if "INVALID" in o:
            print(f"  {t:16} INVALID: {o['INVALID']}")
        else:
            lb = " (lower bound)" if o["precision_is_lower_bound"] else ""
            print(f"  {t:16} TP {o['tp']:3}/{o['documented']:3} recall {o['recall']}  precision {o['precision']}{lb}  "
                  f"nondup {o['nonduplicate_findings']} dup {o['duplicates']}")


def cmd_pool(a):
    cfg, scope, classes, flaws, heldout, review_only = prepare(a)
    pooled = {}
    for r in tools_for(a.run, a.app):
        if not r["valid"]:
            continue
        scoped = [f for f in load_findings(Path(a.run) / r["sarif"]) if in_scope(f, scope)]
        _, _, rest = classify(scoped, flaws, cfg["matching"]["line_tolerance"], heldout)
        for f in rest:
            pooled.setdefault((f["file"], f["line"]), set()).update(f["cwes"])
    rows = [{"file": k[0], "line": k[1], "cwes": sorted(v)} for k, v in sorted(pooled.items())]
    Path(a.out).write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")
    print(f"{len(rows)} unique unmatched locations pooled to {a.out} (tool names removed)")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("score")
    s.add_argument("--run", required=True)
    s.add_argument("--app", required=True)
    s.add_argument("--triage")
    s.add_argument("--out", default=str(ROOT / "benchmark" / "scores"))
    s.set_defaults(fn=cmd_score)
    q = sub.add_parser("pool")
    q.add_argument("--run", required=True)
    q.add_argument("--app", required=True)
    q.add_argument("--out", required=True)
    q.set_defaults(fn=cmd_pool)
    a = p.parse_args()
    a.fn(a)
