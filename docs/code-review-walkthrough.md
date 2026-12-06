# Code-review walkthrough

You use this runbook to re-trace every flaw in `docs/review/` yourself, so that you can defend each one in an interview without notes. It covers only the dev apps (NodeGoat) and the review-only apps (PyGoat, WebGoat subset). Never open DVNA source before the registered run (see `PREREG.md`).

## 0. Set up (5 minutes)
1. `py -3.10 scripts/fetch_targets.py nodegoat pygoat webgoat` clones the three targets at their pinned commits into `targets/`.
2. `py -3.10 scripts/verify_locations.py` confirms that every recorded file and line exists. If it prints nothing but "N flaws checked", the locations are at least in range.
3. Open the target in an editor that shows line numbers. Keep the matching `docs/review/<app>.md` beside it.

## 1. The method you repeat for every flaw
1. **Name the source.** Find where untrusted input enters: a request body, query string, header, cookie, uploaded file, or a value read back from storage. Open the `source` file at the recorded line and say what the attacker controls.
2. **Follow the data.** Read each line between source and sink. For every step ask: does it validate, encode or parameterise? Write down any step that changes the value.
3. **Name the sink.** Open the `sink` file at the recorded line. Say what the dangerous operation is: query build, `eval`, file open, HTML output, outbound request, deserialisation.
4. **Decide.** The flaw is real when input reaches the sink with no effective sanitisation. If you find a guard the review missed, mark the entry FP in your notes and ask whether the rule in `PREREG.md` would still count it.
5. **Check the CWE.** Match the weakness to the CWE in the entry. Ask whether a neighbouring CWE fits better, and why the registered class set contains the one it does.
6. **Write the fix** in one sentence before you read mine. Then compare it with the fix written in the entry.

## 2. Worked example: NodeGoat `NG-A1-01`
- Source: `app/routes/contributions.js:32`. The form field `req.body.preTax` is attacker-controlled.
- Sink: the same line, `eval(req.body.preTax)`. There is no step between source and sink.
- Decide: the `isNaN` checks that appear later run after evaluation, so they do not help. A payload that calls `process.exit()` or `require('child_process')` runs with the app's privileges. CWE-95.
- Fix: `parseInt(req.body.preTax, 10)`, then validate the range.
- Say it in one breath: "The route evals three form fields, so any user runs JavaScript on the server. I replace `eval` with `parseInt` and validate."

## 3. Re-trace checklist
Work one class at a time. Tick a class only when you can explain its source, sink, data flow and fix from memory.

| App | Where to start | What to be able to say |
|---|---|---|
| NodeGoat | `docs/review/nodegoat.md`, NG-A1 to NG-SSRF | Why the three `eval` lines are three flaws. Why the missing CSRF protection is one root cause and four endpoints. Which CWEs in the fixed sets have no instance, and why. |
| PyGoat | `docs/review/pygoat.md` | Why the flawed code sits in `dockerized_labs/`, not in `introduction/views.py`. Where the lab page and the code disagree. |
| WebGoat subset | `docs/review/webgoat.md` | Why the review counts one flaw per sink line, not per route. Why WebGoat code is linked, not copied (GPL). |

## 4. Questions you should be ready for
- "How do you tell a real finding from a false positive?" Source→sink trace, with no effective sanitisation on the path. Give one FP from the extras and the guard that makes it safe.
- "Why were two PyGoat CWE sets widened?" The review showed one lab uses `eval` (CWE-95) and another ends in path traversal (CWE-22). The sets changed before any scanner ran, and `PREREG.md` logs it under Deviations.
- "What does the held-out split protect against?" Rules written while looking at the test app. You write rules on NodeGoat only and run them on DVNA once.
- "Did you discover these?" No. These are training apps with public answers, so you reproduced them by method. `PREREG.md` states how the analysis was drafted.
- "Have you used Fortify or Checkmarx?" No. You used free tools as proxies for the same workflow.

## 5. Keep it honest
If a trace in `docs/review/` does not hold when you re-walk it, do not defend it. Fix the entry and the matching row in `DATA/ground-truth/*-locations.yml`, and run `scripts/verify_locations.py` again. Do this before any scanner has run, and log any change to a scored class in `PREREG.md` under Deviations.
