"""Self-check for score.py's matcher. Run: py -3.10 scripts/test_score.py"""
import json, sys, tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import score  # noqa: E402


def fl(i, line, cwes, kind="documented", verdict=None, cls="C1", file="a.js"):
    return {"id": i, "class": cls, "kind": kind, "verdict": verdict, "file": file, "files": [file],
            "sink_line": line, "cweset": set(cwes), "cwe": next(iter(cwes))}


def f(idx, line, cwes, file="a.js"):
    return {"idx": idx, "rule": "r", "file": file, "line": line, "cwes": set(cwes)}


CFG = {"matching": {"line_tolerance": 5}}
CLASSES = {"C1": {"id": "C1", "cwe": [79, 80]}}

# 1. tolerance: +-5 matches, 6 does not; wrong CWE and wrong file never match
flaws = [fl("F1", 10, [79])]
assert score.match([f(0, 15, [79])], flaws, 5, False).keys() == {"F1"}
assert not score.match([f(0, 16, [79])], flaws, 5, False)
assert not score.match([f(0, 10, [89])], flaws, 5, False)
assert not score.match([f(0, 10, [79], file="b.js")], flaws, 5, False)

# 2. class set: a finding with another CWE of the class set matches (80 is in C1 via the flaw's cweset)
assert score.match([f(0, 10, [80])], [fl("F1", 10, [79, 80])], 5, False)

# 3. greedy by smallest distance: the closer finding wins, the other becomes a duplicate
m, dup, rest = score.classify([f(0, 14, [79]), f(1, 11, [79])], flaws, 5, False)
assert m["F1"]["idx"] == 1 and [d["idx"] for d in dup] == [0] and not rest

# 4. one finding matches one flaw: two flaws, one finding -> only the lowest id gets it on a tie
two = [fl("F2", 10, [79]), fl("F1", 10, [79])]
m, _, _ = score.classify([f(0, 10, [79])], two, 5, False)
assert list(m) == ["F1"]

# 5. documented beats extra on a tie
m, _, _ = score.classify([f(0, 10, [79])], [fl("E1", 10, [79], kind="extra", verdict="TP"), fl("F9", 10, [79])], 5, False)
assert list(m) == ["F9"]

# 6. a finding without CWE is never matched; it is a duplicate only when it sits next to a matched finding
m, dup, rest = score.classify([f(0, 10, [79]), f(1, 12, []), f(2, 40, [])], flaws, 5, False)
assert [d["idx"] for d in dup] == [1] and [r["idx"] for r in rest] == [2]

# 7. held-out: no line requirement, lowest flaw id takes the earliest finding
held = [fl("D2", 0, [79]), fl("D1", 0, [79])]
m, dup, rest = score.classify([f(0, 100, [79]), f(1, 5, [79])], held, 5, True)
assert m["D1"]["idx"] == 0 and m["D2"]["idx"] == 1

# 8. metrics: recall, precision with an extra TP and a triaged TP, lower-bound flag
flaws = [fl("F1", 10, [79]), fl("F2", 50, [79]), fl("E1", 90, [79], kind="extra", verdict="TP")]
finds = [f(0, 10, [79]), f(1, 90, [79]), f(2, 200, [79]), f(3, 300, [79])]
o = score.score_tool(finds, CLASSES, flaws, CFG, {score.key(finds[2]): "TP", score.key(finds[3]): "FP"}, False, False)
assert (o["tp"], o["fn"], o["recall"]) == (1, 1, 0.5), o
assert o["nonduplicate_findings"] == 4 and o["precision"] == 0.75 and not o["precision_is_lower_bound"], o
o = score.score_tool(finds, CLASSES, flaws, CFG, {}, False, True)
assert o["precision_is_lower_bound"] and o["precision"] == 0.5, o

# 9. SARIF parsing: CWE from Semgrep-style and CodeQL-style tags, rule found in extensions
sarif = {"runs": [{"tool": {"driver": {"name": "Semgrep OSS", "rules": [{"id": "s1", "properties": {"tags": ["CWE-79: Improper Neutralization"]}}]},
                            "extensions": [{"rules": [{"id": "q1", "properties": {"tags": ["security", "external/cwe/cwe-089"]}}]}]},
                  "results": [{"ruleId": "s1", "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".\\app\\x.js"}, "region": {"startLine": 7}}}]},
                              {"ruleId": "q1", "locations": [{"physicalLocation": {"artifactLocation": {"uri": "app/y.js"}, "region": {"startLine": 9}}}]},
                              {"ruleId": "none", "locations": [{"physicalLocation": {"artifactLocation": {"uri": "z.js"}}}]}]}]}
with tempfile.TemporaryDirectory() as t:
    p = Path(t) / "x.sarif"
    p.write_text(json.dumps(sarif))
    got = score.load_findings(p)
assert [(g["file"], g["line"], g["cwes"]) for g in got] == [("app/x.js", 7, {79}), ("app/y.js", 9, {89}), ("z.js", 0, set())], got

# 10. scope filter
sc = {"include": ["src/lessons/xss/"], "exclude": []}
assert score.in_scope({"file": "src/lessons/xss/A.java"}, sc) and not score.in_scope({"file": "src/other/A.java"}, sc)
# 11. triage is per finding: a verdict on one finding does not credit another finding on the same line
x, y = dict(f(0, 200, [79]), msg="hardcoded secret"), dict(f(1, 200, [522]), msg="cookie has no domain")
o = score.score_tool([x, y], CLASSES, [fl("F1", 10, [79])], CFG, {score.key(x): "TP", score.key(y): "FP"}, False, False)
assert o["extra_tp_triaged"] == 1 and o["precision"] == 0.5, o
try:  # an unmatched finding without a verdict is an error, not a silent FP
    score.score_tool([x, y], CLASSES, [fl("F1", 10, [79])], CFG, {score.key(x): "TP"}, False, False)
    raise AssertionError("untriaged finding accepted")
except SystemExit:
    pass

# 12. held-out route unit: a finding on the router line of the flaw's route matches, another line of that file does not
r = dict(fl("D1", 0, [352], file="core/h.js"), route_loc=("routes/app.js", 56))
assert score.match([f(0, 56, [352], file="routes/app.js")], [r], 5, True).keys() == {"D1"}
assert not score.match([f(0, 58, [352], file="routes/app.js")], [r], 5, True)

# 13. a rejected (flaw, finding) pair cannot match; another finding can
g0, g1 = dict(f(0, 5, [79]), msg="wrong flaw"), dict(f(1, 9, [79]), msg="right flaw")
m = score.match([g0, g1], [fl("D1", 0, [79])], 5, True, {("D1", score.key(g0))})
assert m["D1"]["idx"] == 1

# 14. a matched extra with verdict FP makes no duplicates; natural id order (A2 before A10)
m, dup, rest = score.classify([f(0, 10, [79]), f(1, 12, [79])], [fl("E1", 10, [79], kind="extra", verdict="FP")], 5, False)
assert not dup and [r["idx"] for r in rest] == [1]
m, _, _ = score.classify([f(0, 10, [79])], [fl("X-A10", 10, [79]), fl("X-A2", 10, [79])], 5, False)
assert list(m) == ["X-A2"]
assert score.route_lines  # parsed against a real checkout in score.prepare
print("test_score: ok")
