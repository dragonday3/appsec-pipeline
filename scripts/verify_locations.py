"""Check every flaw in DATA/ground-truth/*-locations.yml: file exists in targets/<app>, sink/source lines are in range,
ids unique, CWE is an int, line is non-blank. It cannot prove a line is the sink. Run: py -3.10 scripts/verify_locations.py"""
import sys
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parent.parent
bad = 0
for f in sorted((ROOT / "DATA" / "ground-truth").glob("*-locations.yml")):
    d = yaml.safe_load(f.read_text(encoding="utf-8"))
    app = d["app"]
    if not (ROOT / "targets" / app).is_dir():  # CI never fetches the held-out app
        print(f"{f.name}: skipped, targets/{app} is not checked out"); continue
    ids = set()
    for fl in d["flaws"]:
        if fl["id"] in ids:
            print(f"{f.name}: duplicate id {fl['id']}"); bad += 1
        ids.add(fl["id"])
        if not isinstance(fl["cwe"], int):
            print(f"{fl['id']}: cwe not int"); bad += 1
        if "files" in fl:  # held-out unit: files only, no line (routes are checked by score.py)
            for rel in fl["files"]:
                if not (ROOT / "targets" / app / rel).is_file():
                    print(f"{fl['id']}: missing {rel}"); bad += 1
            continue
        for fk, lk in (("file", "sink_line"), ("source_file", "source_line")):
            p = ROOT / "targets" / app / fl[fk]
            if not p.is_file():
                print(f"{fl['id']}: missing {fl[fk]}"); bad += 1; continue
            n = len(p.read_text(encoding="utf-8", errors="replace").splitlines())
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            if not 1 <= fl[lk] <= n:
                print(f"{fl['id']}: {fl[fk]}:{fl[lk]} out of range (1..{n})"); bad += 1
            elif not lines[fl[lk] - 1].strip():
                print(f"{fl['id']}: {fl[fk]}:{fl[lk]} is a blank line"); bad += 1
    print(f"{f.name}: {len(d['flaws'])} flaws checked (file exists; for line-level truth, line in range and non-blank; it does not prove the line is the sink)")
sys.exit(1 if bad else 0)
