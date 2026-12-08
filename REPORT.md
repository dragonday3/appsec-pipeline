# Report

This is the closing write-up of the project. Each claim points to the file or commit that backs it. The detailed numbers are in [`benchmark/RESULTS.md`](benchmark/RESULTS.md), the protocol and every change to it are in [`PREREG.md`](PREREG.md), and the pipeline is described in [`docs/pipeline.md`](docs/pipeline.md).

## What I set out to do

I wanted to practise white-box application security end to end on code with known answers, and to measure my work honestly instead of describing it. There were four parts:

1. Review three deliberately vulnerable apps by hand and trace each documented flaw from source to sink. A fourth, DVNA, was held out and not read.
2. Write my own Semgrep rules and CodeQL queries for JavaScript on one app, NodeGoat, then test them once on an app I had not read, DVNA.
3. Benchmark free SAST tools against my rules, with the matching rule and the held-out procedure fixed in `PREREG.md` before any scan.
4. Build a CI pipeline with a security gate, and show a pull request that adds a flaw being blocked.

## What I did and found

### Manual review

I traced every documented flaw of NodeGoat (36), PyGoat (33) and an eight-lesson WebGoat subset (29) to a file and line, with a CWE and a fix ([`docs/review/`](docs/review/)). Along the way I recorded extra flaws the apps do not document: 15 in NodeGoat (13 real), 40 in PyGoat (32 real) and 9 in WebGoat (2 real). These are training apps with public answers, so I call this "found by method", not discovery.

### Own rules

I wrote 21 Semgrep rules in 10 files and 6 CodeQL queries, each with tests, on NodeGoat only ([`rules/`](rules/)). Before any benchmark run I froze them under the tag `rules-frozen-v1` and pinned their hashes in `tools.lock`. They have not changed since.

### Benchmark

The headline is the single registered run on held-out DVNA, which has 20 documented flaws, scored with the registered scorer. I corrected the scorer after the first scores (see "What went wrong" below); `PREREG.md` keeps the registered numbers as the headline, so the corrected ones are shown beside them and labelled post-hoc.

| Tool | Registered: flaws found (95% interval) | Registered: precision | Post-hoc: found | Post-hoc: strict, right flaw | Post-hoc: precision |
|---|---|---|---|---|---|
| Semgrep default ruleset | 7 (0.18 to 0.57) | 0.78 | 7 | 7 | 0.67 |
| My Semgrep rules | 5 (0.11 to 0.47) | 0.58 | 7 | 5 | 0.65 |
| CodeQL default suite | 6 (0.15 to 0.52) | 0.46 | 6 | 5 | 0.27 |
| CodeQL security-extended | 6 (0.15 to 0.52) | 0.46 | 6 | 5 | 0.27 |
| My CodeQL queries | 2 (0.03 to 0.30) | 1.00 | 2 | 1 | 1.00 |

**My own rules did not beat the default rulesets on the app they were not written on.** Under the registered scorer my Semgrep rules found 5 of 20 against the defaults' 7. Post-hoc, the registered route unit that the first scorer had left out adds two of mine and they tie at 7, and when a match must be about the right flaw they find 5 to the defaults' 7. The conclusion holds under all three. On NodeGoat, where I wrote them, the same rules found 18 of 36 against the defaults' 6. That is an in-sample number. The drop is consistent with the rules being fitted to NodeGoat, but the two apps have different flaws, so it is not a clean measure of overfitting. With 20 flaws, a gap of one or two is noise, so I claim no ranking between the tools on DVNA.

Under the registered scorer, some classes no tool found at all: broken access control, sensitive data exposure, known-vulnerable components, missing logging and CSRF. The first four need knowledge of the application's intent, or an SCA tool, which this benchmark did not include. My CSRF findings sit on the exact routes the solutions name, and they count only once the route unit is scored post-hoc.

### Pipeline and gate

GitHub Actions runs Semgrep, CodeQL, gitleaks, OSV-Scanner, Trivy, Checkov and a Syft SBOM. Actions are pinned by SHA and permissions are least-privilege. SARIF goes to code scanning. The gate fails a pull request on a new high or critical finding that is not in the baseline, and it fails closed if a scanner job fails or produced nothing. A review of this phase found that a failing scanner job would have made GitHub skip the gate, and a skipped required check counts as passing; the gate job now always runs and fails in that case. I have checked that change with actionlint and by reading it, not by breaking a scanner job on purpose. `main` requires the `gate` and `checks` jobs to pass, and the rule applies to administrators too.

[Pull request #2](https://github.com/dragonday3/appsec-pipeline/pull/2) adds a command injection to the demo service. The gate failed it and GitHub refused the merge. After the gate fix described below, the same pull request fails on three new findings: CodeQL's command injection (critical), Semgrep's child-process rule (high) and CodeQL's missing rate limiting (high). It stays open, unmerged, as the record.

## What went wrong, and what I did about it

These are the parts I learned the most from, so I list them rather than smooth them over.

- **My scorer was wrong the first time.** A review after the first scores showed four problems:
  - It applied each blind-triage verdict to every finding on the same line, so a verdict about a hard-coded secret also credited unrelated cookie and rate-limit findings. That inflated precision: CodeQL's default suite on DVNA went from 0.46 to 0.27 once each finding was judged on its own.
  - It scored DVNA by file only, although I had registered "file or route".
  - A file-level match could be about a different flaw in the same file.
  - Findings next to a matched extra that my manual review had called false were counted as harmless duplicates instead of false positives.

  I committed the fix and a dated deviation before re-triaging (commit `23b01fb`). Then fresh agents re-triaged, and I kept the first numbers beside the corrected ones. The registered run is unchanged; the correction is to how it is scored, and it is labelled post-hoc.
- **The gate could never block a CodeQL finding.** The demonstration pull request found this. CodeQL puts each rule's severity score in a part of its SARIF output (`tool.extensions`) that my gate did not read. Every CodeQL finding was therefore graded medium, including the demo's 9.8 command injection, and the pull request was blocked only because Semgrep flagged the same line. I fixed it with a regression test in [pull request #3](https://github.com/dragonday3/appsec-pipeline/pull/3). My own unit tests had passed because I had written them with the rule metadata where I assumed it would be.
- **CI was red for four commits before I noticed.** A checker that verifies my ground-truth locations did not handle DVNA's file-level truth. I fixed it in `f6624c9`. I now look at the CI result of each push, not just the push.
- **GitHub push protection blocked a push of raw tool output** because a scanner had quoted a sample Stripe key from PyGoat. I redact such values before hashing and committing, and I record the hash of the raw output.
- **CodeQL ran out of memory on WebGoat**, both at the registered 1500 MB and in the one re-run the protocol allows. Those two results are reported as not completed, not dropped.
- **My first gitleaks allowlist hid real secrets.** A path-plus-value rule in gitleaks 8.30.1 also suppressed other secrets in the same file, and a later path exemption for the benchmark output would have hidden any secret there. I tested both with planted keys, and the allowlist is now one hash file by path (`tools.lock`), plus exact values and exact line shapes.

## Limits

- **Training apps with public answers.** None of this is discovery. NodeGoat and DVNA are famous, and the default rules may have been written or tested against them, so the default numbers may be optimistic.
- **AI involvement.** I worked with an AI assistant throughout. It drafted parts of my analysis and rules, wrote much of the code (the pipeline, the gate, the benchmark runner and the scorer) and drafted this report; the commit trailers show where. It has very likely seen these apps' solutions. Fresh AI agents, not I, wrote the DVNA location truth, did the blind triage, and judged whether a match was about the right flaw. Each agent saw only the target's source and its one input file, with tool names removed. The finding messages can still hint at which findings came from my rules, because I wrote those messages.
- **Triage is soft.** Two triage agents judging the same single findings disagreed on 8 of 27 in NodeGoat and 6 of 34 in DVNA. Precision moves with the triager. Recall, which no triager touches, is the firmer number.
- **Part of the scoring is post-hoc.** The registered run is unchanged, and its registered-scorer numbers are the headline. I corrected how it is scored after I had seen the first scores, so the tie at 7, the strict column and the corrected precision are post-hoc and labelled so. `benchmark/RESULTS.md` shows both sets side by side.
- **Small samples.** DVNA has 20 documented flaws and the intervals are wide.
- **Not everything ran.** SonarQube Community Build was not run because about 2 GB of RAM was free. CodeQL did not complete on WebGoat. No SCA tool is in the comparison, and no commercial tool was used. The free tools are stand-ins, and I claim no experience with Fortify, Checkmarx or similar tools.
- **The held-out app is now spent.** I have seen DVNA's answers, so any later version of my rules cannot be tested on it honestly. That would need a new held-out app.
- **The gate trusts the pull request.** GitHub runs the pull request's own copy of the workflows, `scripts/gate.py` and `baseline/baseline.json`, so a pull request that edits them can pass itself, for example by adding any job named `gate` that succeeds. Inline suppressions also do not block. Branch protection here requires no review, so nothing enforces a look at those changes. An administrator can also switch branch protection off.
- **The gate only catches what the scanners catch**, and on these apps the default rulesets found between 17% and 35% of the documented flaws.

## What I would do next

- Protect `.github/workflows/`, `scripts/gate.py` and `baseline/` with a CODEOWNERS rule and required review, so that a pull request cannot change its own gate.
- Add an SCA tool to the benchmark, and run SonarQube on a machine with more memory.
- Pick a fresh held-out JavaScript app before touching the rules again, and register it first.
- Have a human, not an agent, triage a sample of findings to measure how far the AI triage can be trusted.
