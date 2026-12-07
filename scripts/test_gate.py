"""Self-check for gate.py. Run: py -3.10 scripts/test_gate.py"""
import json, subprocess, sys, tempfile
from pathlib import Path

GATE = Path(__file__).with_name("gate.py")


def sarif(tool, results, rules=()):
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool, "rules": list(rules)}},
                                          "results": results}]}


def res(rule, uri, line, level="error", msg="m", **extra):
    return {"ruleId": rule, "level": level, "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}],
            **extra}


def run(*args):
    r = subprocess.run([sys.executable, str(GATE), *map(str, args)], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


with tempfile.TemporaryDirectory() as t:
    t = Path(t)
    (t / "a.js").write_text("x\neval(req.body.a)\n")
    (sd := t / "s").mkdir()
    (sd / "sg.sarif").write_text(json.dumps(sarif("Semgrep OSS", [res("r1", "a.js", 2)])))
    base = t / "base.json"
    assert run("baseline", "--sarif", sd, "--out", base, "--root", t, "--require", "semgrep")[0] == 0

    # same finding, moved down two lines: still baselined -> pass
    (t / "a.js").write_text("x\n\n\neval(req.body.a)\n")
    (sd / "sg.sarif").write_text(json.dumps(sarif("Semgrep OSS", [res("r1", "a.js", 4)])))
    code, out = run("check", "--sarif", sd, "--baseline", base, "--root", t)
    assert code == 0 and "GATE: PASS" in out, out

    # new high finding in a new place -> fail
    (t / "b.js").write_text("exec(q)\n")
    (sd / "sg.sarif").write_text(json.dumps(sarif("Semgrep OSS", [res("r1", "a.js", 4), res("r2", "b.js", 1)])))
    code, out = run("check", "--sarif", sd, "--baseline", base, "--root", t)
    assert code == 1 and "NEW high" in out and "b.js:1" in out, out

    # new LOW/medium finding does not block
    (sd / "sg.sarif").write_text(json.dumps(sarif("Semgrep OSS", [res("r1", "a.js", 4), res("r3", "b.js", 1, "note")])))
    assert run("check", "--sarif", sd, "--baseline", base, "--root", t)[0] == 0

    # numeric security-severity wins over level: 9.8 -> critical -> blocks even at level=note
    (sd / "sg.sarif").write_text(json.dumps(sarif("CodeQL", [res("q", "b.js", 1, "note", properties={"security-severity": "9.8"})])))
    code, out = run("check", "--sarif", sd, "--baseline", base, "--root", t)
    assert code == 1 and "critical" in out, out

    # CodeQL layout: no result level, rule and its 9.8 score live in tool.extensions -> critical -> blocks
    cq = sarif("CodeQL", [{k: v for k, v in res("js/command-line-injection", "b.js", 1).items() if k != "level"}])
    cq["runs"][0]["tool"]["extensions"] = [{"name": "codeql/javascript-queries", "rules": [
        {"id": "js/command-line-injection", "properties": {"security-severity": "9.8"}}]}]
    (sd / "sg.sarif").write_text(json.dumps(cq))
    code, out = run("check", "--sarif", sd, "--baseline", base, "--root", t)
    assert code == 1 and "NEW critical" in out, out

    # the same rule id in two packs: the result's exact pointer (toolComponent + index) picks the right score,
    # where the id map alone would take the last one (2.0)
    r = {k: v for k, v in res("dup/id", "b.js", 1).items() if k != "level"}
    r["rule"] = {"id": "dup/id", "index": 0, "toolComponent": {"index": 0}}
    cq = sarif("CodeQL", [r])
    cq["runs"][0]["tool"]["extensions"] = [{"name": "p1", "rules": [{"id": "dup/id", "properties": {"security-severity": "9.1"}}]},
                                           {"name": "p2", "rules": [{"id": "dup/id", "properties": {"security-severity": "2.0"}}]}]
    (sd / "sg.sarif").write_text(json.dumps(cq))
    code, out = run("check", "--sarif", sd, "--baseline", base, "--root", t)
    assert code == 1 and "NEW critical" in out, out

    # fail closed: required tool missing, empty dir, corrupt file
    (sd / "sg.sarif").write_text(json.dumps(sarif("Semgrep OSS", [])))
    assert run("check", "--sarif", sd, "--baseline", base, "--root", t, "--require", "codeql")[0] != 0
    (t / "empty").mkdir()
    assert run("check", "--sarif", t / "empty", "--baseline", base, "--root", t)[0] != 0
    (sd / "bad.sarif").write_text("{not json")
    assert run("check", "--sarif", sd, "--baseline", base, "--root", t)[0] != 0
    (sd / "bad.sarif").unlink()

    # gitleaks emits neither level nor score: still blocks (treated as high)
    (t / "k.js").write_text('key = "x"\n')
    leak = {"ruleId": "stripe-access-token", "message": {"text": "m"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "k.js"}, "region": {"startLine": 1}}}]}
    (sd / "sg.sarif").write_text(json.dumps(sarif("gitleaks", [leak])))
    code, out = run("check", "--sarif", sd, "--baseline", base, "--root", t)
    assert code == 1 and "NEW high" in out, out
    # ...and the same shape from an unknown tool is only medium
    (sd / "sg.sarif").write_text(json.dumps(sarif("othertool", [leak])))
    assert run("check", "--sarif", sd, "--baseline", base, "--root", t)[0] == 0

    # a second identical flawed line next to a baselined one is NEW
    (t / "d.js").write_text("eval(x)\neval(x)\n")
    one = [res("r9", "d.js", 1, msg="same")]
    (sd / "sg.sarif").write_text(json.dumps(sarif("Semgrep OSS", one)))
    base2 = t / "base2.json"
    run("baseline", "--sarif", sd, "--out", base2, "--root", t)
    (sd / "sg.sarif").write_text(json.dumps(sarif("Semgrep OSS", one + [res("r9", "d.js", 2, msg="same")])))
    code, out = run("check", "--sarif", sd, "--baseline", base2, "--root", t)
    assert code == 1 and "NEW high" in out and "d.js:" in out, out

    # advisory tools: changed message text does not make a baselined finding new
    (t / "package-lock.json").write_text("{}\n")
    (sd / "sg.sarif").write_text(json.dumps(sarif("osv-scanner", [res("GHSA-1", "package-lock.json", 1, msg="pkg 1.0")])))
    base3 = t / "base3.json"
    run("baseline", "--sarif", sd, "--out", base3, "--root", t)
    (sd / "sg.sarif").write_text(json.dumps(sarif("osv-scanner", [res("GHSA-1", "package-lock.json", 1, msg="pkg 1.0 fixed in 1.1")])))
    assert run("check", "--sarif", sd, "--baseline", base3, "--root", t)[0] == 0

    # results the tool marks suppressed never block
    (sd / "sg.sarif").write_text(json.dumps(sarif("Semgrep OSS", [res("r5", "b.js", 1, suppressions=[{"kind": "inSource"}])])))
    code, out = run("check", "--sarif", sd, "--baseline", base, "--root", t)
    assert code == 0 and "1 suppressed" in out, out
print("test_gate: ok")
