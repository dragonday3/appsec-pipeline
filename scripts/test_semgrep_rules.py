"""Run `semgrep --test` once per rule file (a single run over the directory races on ~/.semgrep/settings.yml on Windows).
Run: .venv/Scripts/python.exe scripts/test_semgrep_rules.py"""
import shutil, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SEMGREP = shutil.which("semgrep") or str(ROOT / ".venv" / "Scripts" / "semgrep.exe")
fail = 0
for rule in sorted((ROOT / "rules" / "semgrep").glob("*.yaml")):
    r = subprocess.run([str(SEMGREP), "--test", "--metrics=off", "--disable-version-check", "--config", str(rule), str(rule.with_suffix(".js"))],
                       capture_output=True, text=True)
    ok = r.returncode == 0 and "All tests passed" in r.stdout + r.stderr
    print(f"{rule.name}: {'ok' if ok else 'FAIL'}")
    if not ok:
        fail += 1
        print((r.stdout + r.stderr)[-800:])
sys.exit(1 if fail else 0)
