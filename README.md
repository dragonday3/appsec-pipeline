# appsec-pipeline

White-box application security work on deliberately vulnerable apps: manual secure code review, custom Semgrep and CodeQL rules with a held-out evaluation, a benchmark of free SAST tools, and a CI pipeline with a security gate.

**Status: scaffold and pre-registration only.** This first commit contains no review notes, no rules and no scan results. `PREREG.md` is dated by the commit so the protocol exists before the data.

## What I am building
1. **Manual secure code review** of NodeGoat, PyGoat and a WebGoat lesson subset. For each documented flaw I write a source→sink trace (file:line, CWE, data-flow diagram, fix).
2. **Custom rules** for JavaScript: Semgrep rules and CodeQL queries with rule tests, written on NodeGoat (dev) only, evaluated once on DVNA (held-out).
3. **Benchmark**: Semgrep CE defaults vs CodeQL default suites vs SonarQube Community (if my RAM allows) vs my own rules, scored as TP/FP/FN with a matching rule fixed before any run.
4. **Pipeline** in GitHub Actions: Semgrep, CodeQL, gitleaks, OSV-Scanner/Trivy, Syft CycloneDX SBOM, Checkov, SARIF to code scanning, actions pinned by SHA, least-privilege permissions, and a gate that fails on new high/critical findings. I will show a PR that adds a flaw to a small demo service and gets blocked.

## Honest scope
- These are training apps with public answers. My findings are "reproduced" or "found by method", not discoveries.
- An AI assistant drafts parts of my analysis, rules and text, and has probably seen these apps' public solutions. The benchmark measures method and tool coverage on known-vulnerable code.
- I use free tools. They stand in for commercial SAST such as Fortify or Checkmarx, which I have not used.
- CodeQL CLI is used only to analyse open-source code, as its terms allow.

## Layout
- `PREREG.md`: registered protocol (split, matching rule, held-out hygiene)
- `DATA/targets.yml`: pinned commits; `DATA/LICENSES.md`: licences
- `DATA/ground-truth/`: each app's own vulnerability list at the pinned commit
- `scripts/fetch_targets.py`: clone targets at the pinned SHAs and verify them (`py -3.10 scripts/fetch_targets.py`)
