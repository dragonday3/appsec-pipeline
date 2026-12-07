"""Score frozen benchmark output against ground truth with the matching rule in PREREG.md.

  py -3.10 scripts/score.py score --run benchmark/runs/dev-1 --app nodegoat [--triage FILE] [--out DIR]
  py -3.10 scripts/score.py pool  --run benchmark/runs/dev-1 --app nodegoat --out pooled.json
  py -3.10 scripts/score.py pairs --run benchmark/runs/heldout-1 --app dvna --out pairs.json

`score` writes <out>/<app>.json (all numbers) and prints a short table.
`pool` lists the unmatched, non-duplicate findings of all valid tools, one row per finding
(file, line, CWEs, message) with the tool and rule name removed, so that they can be triaged blind.
`pairs` lists every (held-out flaw, finding) pair the matcher may use, for the "right flaw" check.
Version 2 (see PREREG.md, deviation of 2026-12-07 after heldout-1 was scored). The registered
numbers in benchmark/scores/dev-1 and heldout-1 come from this file at commit 2009940. Stdlib plus PyYAML."""
import argparse, hashlib, json, re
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
            msg = " ".join(((res.get("message") or {}).get("text") or "").split())[:400]
            out.append({"idx": len(out), "rule": rid, "file": uri,
                        "line": (phys.get("region") or {}).get("startLine") or 0, "cwes": cwes, "msg": msg})
    return out


def key(f):
    """Triage key of one finding: file, line, CWEs and message. The tool and rule name are not part of it."""
    raw = f"{f['file']}|{f['line']}|{sorted(f['cwes'])}|{f.get('msg', '')}"
    return hashlib.sha256(raw.encode()).hexdigest()[:12]


def nat(fid):
    return [int(t) if t.isdigit() else t for t in re.split(r"(\d+)", fid)]


def route_lines(app_dir):
    """Map 'METHOD /path' to (file, line) of its Express router call, using the mounts in server.js."""
    app_dir = Path(app_dir)
    mounts = re.findall(r"app\.use\(\s*'([^']*)'\s*,\s*require\(\s*'\./routes/(\w+)'", (app_dir / "server.js").read_text(encoding="utf-8"))
    out = {}
    for prefix, name in mounts:
        rel = f"routes/{name}.js"
        for n, line in enumerate((app_dir / rel).read_text(encoding="utf-8").splitlines(), 1):
            m = re.search(r"router\.(get|post|put|delete|patch)\(\s*'([^']+)'", line)
            if m:
                out[f"{m.group(1).upper()} {(prefix.rstrip('/') + m.group(2)) or '/'}"] = (rel, n)
    return out


def in_scope(f, scope):
    return any(f["file"].startswith(p) for p in scope["include"]) and \
        not any(f["file"].startswith(p) for p in scope["exclude"])


def load_truth(app, routes=None):
    gt = ROOT / "DATA" / "ground-truth"
    classes = {c["id"]: c for c in yaml.safe_load((gt / f"{GT_NAME.get(app, app)}.yml").read_text(encoding="utf-8"))["classes"]}
    flaws = yaml.safe_load((gt / f"{app}-locations.yml").read_text(encoding="utf-8"))["flaws"]
    for fl in flaws:
        cl = classes.get(fl["class"])
        fl["cweset"] = set(cl["cwe"]) if cl and cl.get("cwe") else {int(fl["cwe"])}
        fl["files"] = fl.get("files") or [fl["file"]]
        fl["route_loc"] = None
        if routes is not None and fl.get("route"):
            if fl["route"] not in routes:
                raise SystemExit(f"{fl['id']}: route {fl['route']!r} not found in the target's router files")
            fl["route_loc"] = routes[fl["route"]]
    return classes, flaws


# ---------- matching ----------
def candidates(f, fl, tol, heldout):
    """Distance of a finding to a flaw under the registered unit, or None when it cannot match."""
    if not f["cwes"] & fl["cweset"]:
        return None
    if heldout:  # CWE class + (file or route): the route is the line of its router call
        return 0 if f["file"] in fl["files"] or (f["file"], f["line"]) == fl.get("route_loc") else None
    d = abs(f["line"] - fl["sink_line"])
    return d if f["file"] in fl["files"] and d <= tol else None


def match(findings, flaws, tol, heldout, rejected=frozenset()):
    """Greedy one-to-one assignment. `rejected` holds (flaw id, finding key) pairs judged to be a different flaw."""
    pairs = []
    for f in findings:
        for fl in flaws:
            d = candidates(f, fl, tol, heldout)
            if d is not None and (fl["id"], key(f)) not in rejected:
                pairs.append((d, 0 if fl["kind"] == "documented" else 1, nat(fl["id"]), f["idx"], fl["id"], f))
    pairs.sort(key=lambda p: p[:4])
    used_f, used_fl, matched = set(), set(), {}
    for _, _, _, idx, fid, f in pairs:
        if idx in used_f or fid in used_fl:
            continue
        used_f.add(idx)
        used_fl.add(fid)
        matched[fid] = f
    return matched


def classify(findings, flaws, tol, heldout):
    matched = match(findings, flaws, tol, heldout)
    mf = {f["idx"] for f in matched.values()}
    byid = {fl["id"]: fl for fl in flaws}
    # only a match to a real flaw (documented, or an extra with verdict TP) makes its neighbours duplicates
    anchors = [m for fid, m in matched.items() if byid[fid]["kind"] == "documented" or byid[fid].get("verdict") == "TP"]
    dup, rest = [], []
    for f in findings:
        if f["idx"] in mf:
            continue
        is_dup = any(m["file"] == f["file"] and abs(m["line"] - f["line"]) <= tol and
                     (not f["cwes"] or f["cwes"] & m["cwes"]) for m in anchors)
        (dup if is_dup else rest).append(f)
    return matched, dup, rest


# ---------- scoring ----------
def score_tool(findings, classes, flaws, cfg, triage, heldout, review_only, rejected=None):
    tol = cfg["matching"]["line_tolerance"]
    matched, dup, rest = classify(findings, flaws, tol, heldout)
    doc = [fl for fl in flaws if fl["kind"] == "documented"]
    byid = {fl["id"]: fl for fl in flaws}
    tp = [fid for fid in matched if byid[fid]["kind"] == "documented"]
    extra_matched = [fid for fid in matched if byid[fid]["kind"] != "documented"]
    extra_tp = [fid for fid in extra_matched if byid[fid].get("verdict") == "TP"]
    untriaged = [f for f in rest if triage and key(f) not in triage]
    if untriaged and not review_only:
        raise SystemExit(f"{len(untriaged)} unmatched findings have no triage verdict (first: {untriaged[0]['file']}:{untriaged[0]['line']})")
    triaged_tp = [f for f in rest if triage.get(key(f)) == "TP"]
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
        "tp_ids": sorted(tp, key=nat), "fn_ids": sorted((fl["id"] for fl in doc if fl["id"] not in matched), key=nat),
    } | (strict(findings, flaws, tol, heldout, rejected, len(doc)) if rejected is not None else {})


def strict(findings, flaws, tol, heldout, rejected, ndoc):
    """Recall when pairs judged to be about a different flaw may not match. Precision is not recomputed."""
    m = match(findings, flaws, tol, heldout, rejected)
    tp = sorted((fid for fid in m if next(fl for fl in flaws if fl["id"] == fid)["kind"] == "documented"), key=nat)
    return {"tp_strict": len(tp), "recall_strict": round(len(tp) / ndoc, 3) if ndoc else None, "tp_ids_strict": tp}


def run_info(run_dir):
    return json.loads((Path(run_dir) / "run.json").read_text(encoding="utf-8"))


def tools_for(run_dir, app):
    info = run_info(run_dir)
    return [r for r in info["results"] if r["app"] == app and r["tool"] != "codeql-dbcreate"]


def prepare(a):
    cfg = yaml.safe_load((ROOT / "DATA" / "benchmark.yml").read_text(encoding="utf-8"))
    scope = cfg["apps"][a.app]["scope"]
    heldout = cfg["apps"][a.app]["role"] == "held-out"
    routes = route_lines(ROOT / "targets" / a.app) if heldout else None
    classes, flaws = load_truth(a.app, routes)
    return cfg, scope, classes, flaws, heldout, cfg["apps"][a.app]["role"] == "review-only"


def load_keyed(path, field):
    rows = yaml.safe_load(Path(path).read_text(encoding="utf-8"))[field]
    bad = [r for r in rows if not isinstance(r.get("k"), str) or len(r["k"]) != 12]
    if bad:  # an unquoted hex key can load as a number in YAML
        raise SystemExit(f"{path}: {len(bad)} rows have a k that is not a 12-character string, first: {bad[0]}")
    return rows


def cmd_score(a):
    cfg, scope, classes, flaws, heldout, review_only = prepare(a)
    triage, rejected = {}, None
    if a.triage:
        triage = {t["k"]: t["verdict"] for t in load_keyed(a.triage, "triage")}
    if a.pairs:
        rows = load_keyed(a.pairs, "pairs")
        if any(not isinstance(p.get("same_flaw"), bool) for p in rows):
            raise SystemExit(f"{a.pairs}: same_flaw must be true or false in every row")
        missing = set(candidate_pairs(a)) - {(p["flaw"], p["k"]) for p in rows}
        if missing:  # a pair with no judgement must not count as the same flaw by default
            raise SystemExit(f"{a.pairs}: {len(missing)} candidate pairs have no judgement, first: {sorted(missing)[0]}")
        rejected = {(p["flaw"], p["k"]) for p in rows if p["same_flaw"] is False}
    res = {"app": a.app, "run": Path(a.run).name, "role": cfg["apps"][a.app]["role"], "scorer": "v2", "tools": {}}
    for r in tools_for(a.run, a.app):
        if not r["valid"]:
            res["tools"][r["tool"]] = {"INVALID": r["invalid_reason"]}
            continue
        fs = load_findings(Path(a.run) / r["sarif"])
        scoped = [f for f in fs if in_scope(f, scope)]
        out = score_tool(scoped, classes, flaws, cfg, triage, heldout, review_only, rejected)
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
            pooled[key(f)] = {"k": key(f), "file": f["file"], "line": f["line"], "cwes": sorted(f["cwes"]), "message": f["msg"]}
    rows = sorted(pooled.values(), key=lambda r: (r["file"], r["line"], r["k"]))
    Path(a.out).write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")
    print(f"{len(rows)} unmatched findings pooled to {a.out} (tool and rule names removed)")


def cmd_pairs(a):
    rows = sorted(candidate_pairs(a).values(), key=lambda r: (nat(r["flaw"]), r["file"], r["line"], r["k"]))
    Path(a.out).write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")
    print(f"{len(rows)} candidate (flaw, finding) pairs written to {a.out} (tool and rule names removed)")


def candidate_pairs(a):
    cfg, scope, classes, flaws, heldout, _ = prepare(a)
    pairs = {}
    for r in tools_for(a.run, a.app):
        if not r["valid"]:
            continue
        for f in load_findings(Path(a.run) / r["sarif"]):
            if not in_scope(f, scope):
                continue
            for fl in flaws:
                if fl["kind"] == "documented" and candidates(f, fl, cfg["matching"]["line_tolerance"], heldout) is not None:
                    pairs[(fl["id"], key(f))] = {"flaw": fl["id"], "flaw_note": fl["note"], "k": key(f), "file": f["file"],
                                                 "line": f["line"], "cwes": sorted(f["cwes"]), "message": f["msg"]}
    return pairs


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("score")
    s.add_argument("--run", required=True)
    s.add_argument("--app", required=True)
    s.add_argument("--triage")
    s.add_argument("--pairs", help="right-flaw judgements; adds strict recall")
    s.add_argument("--out", default=str(ROOT / "benchmark" / "scores"))
    s.set_defaults(fn=cmd_score)
    q = sub.add_parser("pool")
    q.add_argument("--run", required=True)
    q.add_argument("--app", required=True)
    q.add_argument("--out", required=True)
    q.set_defaults(fn=cmd_pool)
    r = sub.add_parser("pairs")
    r.add_argument("--run", required=True)
    r.add_argument("--app", required=True)
    r.add_argument("--out", required=True)
    r.set_defaults(fn=cmd_pairs)
    a = p.parse_args()
    a.fn(a)
