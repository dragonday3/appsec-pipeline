# appsec-pipeline

White-box application security work on deliberately vulnerable apps: manual secure code review, custom Semgrep and CodeQL rules with a held-out evaluation, a benchmark of free SAST tools, and a CI pipeline with a security gate.

**Status: done. The write-up is [`REPORT.md`](REPORT.md).** Protocol, manual review, custom rules, the CI pipeline and the benchmark are complete. Results are in [`benchmark/RESULTS.md`](benchmark/RESULTS.md): on the held-out app my own rules did not beat the default rulesets. The pipeline gate is baselined with 3 medium or low findings in the demo service, and it is a required check on `main`: [pull request #2](https://github.com/dragonday3/appsec-pipeline/pull/2) adds a command injection and is blocked. `PREREG.md` was pushed first (tag `prereg-v1`) so that the protocol exists before the data.

## What I am building
1. **Manual secure code review** of NodeGoat, PyGoat and a WebGoat lesson subset. For each documented flaw I write a source→sink trace (file:line, CWE, data-flow diagram, fix).
2. **Custom rules** for JavaScript: Semgrep rules and CodeQL queries with rule tests, written on NodeGoat (dev) only, evaluated once on DVNA (held-out).
3. **Benchmark**: Semgrep CE defaults vs CodeQL default suites vs SonarQube Community (if my RAM allows) vs my own rules, scored as TP/FP/FN with a matching rule fixed before any run.
4. **Pipeline** in GitHub Actions: Semgrep, CodeQL, gitleaks, OSV-Scanner/Trivy, Syft CycloneDX SBOM, Checkov, SARIF to code scanning, actions pinned by SHA, least-privilege permissions, and a gate that fails on new high/critical findings. A PR that adds a flaw to a small demo service gets blocked (#2).

## Honest scope
- These are training apps with public answers. My findings are "reproduced" or "found by method", not discoveries.
- An AI assistant drafts parts of my analysis, rules and text, and has probably seen these apps' public solutions. The benchmark measures method and tool coverage on known-vulnerable code.
- I use free tools. They stand in for commercial SAST such as Fortify or Checkmarx, which I have not used.
- CodeQL CLI is used only to analyse open-source code, as its terms allow.

## Layout
- `REPORT.md`: the final write-up, with what went wrong and the limits
- `PREREG.md`: registered protocol (split, matching rule, held-out hygiene)
- `DATA/targets.yml`: pinned commits; `DATA/LICENSES.md`: licences
- `DATA/ground-truth/`: each app's own vulnerability list at the pinned commit
- `scripts/fetch_targets.py`: clone targets at the pinned SHAs and verify them (`py -3.10 scripts/fetch_targets.py`)
- `docs/review/`: source-to-sink traces for each documented flaw; `docs/code-review-walkthrough.md`: how to re-trace them
- `rules/semgrep/`, `rules/codeql/`: my JavaScript rules and queries, each with tests
- `docs/pipeline.md`: the GitHub Actions pipeline and gate; `.github/workflows/`: the workflows; `scripts/gate.py`: the gate
- `demo/service/`: the small service the gate demo targets; `baseline/baseline.json`: findings that existed when the gate was switched on
- `tools.lock`, `DATA/benchmark.yml`, `scripts/bench_run.py`, `scripts/score.py`: the registered benchmark (tools and rule content pinned, runner, matcher). `benchmark/runs/` holds raw tool output with hashes in each `run.json`. `benchmark/triage/` holds the blind triage, `benchmark/scores/` the scores (registered and corrected `-v2`), and `scripts/make_results.py` builds `benchmark/RESULTS.md`.

## Running the benchmark
The runner needs the tools installed outside the repository. Point it at them with environment variables: `APPSEC_TOOLS` (default `./_tools`), `CODEQL` (the `codeql` binary, default: the one on `PATH`), `APPSEC_DB_ROOT` (CodeQL databases, default `$APPSEC_TOOLS/db`) and `APPSEC_REGISTRY_PACK` (the Semgrep default pack file whose SHA-256 is pinned in `tools.lock`, default `$APPSEC_TOOLS/registry/p-default.yaml`). `py -3.10 scripts/bench_run.py --run-id <id> --apps <a,b>` refuses to start if the working tree is dirty or any installed tool or rule file differs from `tools.lock`.
