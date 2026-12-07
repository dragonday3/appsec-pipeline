# Pipeline

I run six scanners on every pull request and every push to `main`, then one gate job decides whether the change can merge. The workflows are `.github/workflows/security.yml` (scanners and gate) and `.github/workflows/ci.yml` (my own tests).

**State today:** both workflows have run on GitHub (pull request 1). The first run failed the gate on HIGH Trivy findings in the demo image: `npm`'s bundled `tar`, then outdated Alpine busybox and OpenSSL packages. I fixed them in the image (removed npm from the runtime layer, added `apk upgrade`) and did not baseline them. `baseline/baseline.json` now holds the three findings that remain, all medium or low, all in `demo/service/app.js`: my own helmet and CSRF rules, and a registry rule about `csurf`. The demo service is a cookie-less JSON API, so the CSRF finding is arguably noise, and I baselined it instead of suppressing it. I turn `gate` into a required check at the end of Phase 6.

## What runs

| Job | Tool | What it looks at | Output |
|---|---|---|---|
| `semgrep` | Semgrep 1.188.0, `p/default` plus `rules/semgrep` | all source in this repo | SARIF |
| `codeql` | CodeQL (JavaScript/TypeScript, `security-extended`), via the pinned `codeql-action` | all JavaScript except the rule-test fixtures and targets (`.github/codeql/codeql-config.yml`) | SARIF |
| `gitleaks` | gitleaks 8.30.1 | full git history | SARIF |
| `osv` | OSV-Scanner 2.7.1 | lockfiles (the demo service's `package-lock.json`) | SARIF |
| `trivy` | Trivy 0.77.0 | the built demo container image, HIGH and CRITICAL | SARIF |
| `checkov` | Checkov 3.4.14 | the Dockerfile and the workflow files | SARIF |
| `sbom` | Syft 1.57.2 | the demo service | CycloneDX JSON artifact |
| `gate` | `scripts/gate.py` | the SARIF from the six scanners | pass or fail |
| `upload-sarif` | `codeql-action/upload-sarif` | the same SARIF | code scanning alerts |

The demo service is `demo/service/`: a small Express notes API that starts clean. The demo pull request in Phase 6 adds one flaw to it.

## Hardening choices
- **Every third-party action is pinned to a full commit SHA**, with the tag in a trailing comment. A moved tag cannot change what runs.
- **Tools that are not actions are downloaded at a fixed version and checked against a SHA-256** I copied from the project's own checksum file. Semgrep and Checkov are installed with pip at an exact version. (pip does not verify hashes here, so those two trust PyPI at that version.)
- **Least privilege.** The workflow-level `permissions` is empty. Each job asks for `contents: read`. Only `codeql` and `upload-sarif` also get `security-events: write`.
- **No credentials persist.** Every checkout uses `persist-credentials: false`. No job uses secrets, and no step interpolates event data into a shell command.
- **Fork pull requests** skip `upload-sarif` (their token cannot write security events). The gate still runs on them.
- I linted both workflows locally with `actionlint` 1.7.12 (not a CI step). Checkov scans them in CI as well.
- `.gitleaks.toml` allows: `tools.lock` by path (versions and SHA-256 hashes), the own-rule hash lines of `benchmark/runs/*/run.json` by an exact line shape, and seven exact fake or public values (three in rule fixtures and review notes, four payloads of public sample JWTs quoted in raw benchmark output). I first tried path-plus-value rules and found that gitleaks 8.30.1 then also hid a different secret in the same file, so the value rules are by value only. I checked with planted keys that a new secret in a fixture, in raw benchmark output or elsewhere in `run.json` is still reported.

## How the gate decides
`scripts/gate.py check` reads every SARIF file and builds a fingerprint per finding: tool, rule, file, the text of the flagged line and the message. The line number is not part of it, so a finding that only moved is not new. A finding is **new** if its fingerprint is not in `baseline/baseline.json`.

Where several identical findings exist (the same rule, file, line text and message), each gets a number, so a second copy of a baselined flaw is still new. For Trivy and OSV-Scanner, whose findings are advisories and not code, the fingerprint is only rule and file, so advisory text that changes does not resurrect a baselined finding.

Severity comes from the numeric `security-severity` when the tool gives one (9 and up is critical, 7 and up is high), otherwise from the SARIF level (error is high, warning is medium, note is low). Per tool: CodeQL and Trivy give a score. OSV-Scanner gives a score when the advisory has CVSS and otherwise level warning, which is medium and does not block. Semgrep gives a level, and ERROR rules block. gitleaks gives neither, which the gate would read as medium, so it treats every gitleaks result as high: any new secret blocks. The gate fails when a new finding is high or critical. New medium and low findings are listed but do not block. Results that the tool marks as suppressed are counted and printed, not gated.

The gate **fails closed**: a scanner job that fails, is cancelled or is skipped fails the gate job (it runs with `if: always()`, because GitHub counts a skipped required check as passing), and no SARIF at all, an unparsable file, or a required scanner (`semgrep,codeql,gitleaks,osv-scanner,trivy,checkov`) that produced no run all fail the job. A scanner that crashes cannot turn the gate green.

`baseline/baseline.json` holds the findings that already existed when I switched the gate on. I create it with `gate.py baseline` from the SARIF of a run on `main`, and I review it before committing. `py -3.10 scripts/test_gate.py` checks the gate itself: a moved finding passes, a new high fails, a new low passes, a 9.8 score blocks even at level `note`, and each fail-closed case fails.

## Limits
- **The gate is only as good as the scanners.** It catches what these tools catch. My benchmark shows how much that is on known-vulnerable apps, and it is not everything.
- **A one-line edit to a baselined finding looks new**, because the flagged line is part of the fingerprint. That errs towards blocking.
- **Inline suppressions** (`// nosemgrep`) either remove a finding from the SARIF or mark it suppressed, and neither blocks, so a pull request can hide a finding that way. The gate prints how many results the tool marked suppressed, and a reviewer sees the comment in the diff. Nothing stops a reviewer from missing it.
- **The gate trusts the pull request's own files.** On a pull request GitHub runs the pull request's own copy of `.github/workflows/`, `scripts/gate.py` and `baseline/baseline.json`. A pull request that edits any of them can pass itself, for example by adding any job named `gate` that succeeds. Branch protection requires no review here, so nothing enforces a look at those files. A CODEOWNERS rule with required review would close this, and I have not set one up.
- **gitleaks scans history but the gate reads the working tree** for the flagged line, so rewriting history invalidates baselined secret fingerprints. A new secret in a pull request is still new.
- **The gate has no schedule.** A newly published CVE can fail an unrelated pull request, and that is the intended behaviour: the dependency is vulnerable whichever pull request notices.
- **Checkov reports no severity of its own**, so the gate falls back to the SARIF level and a new Checkov finding at level error blocks. I run it with `--soft-fail` so that its own exit code does not decide anything: the gate does. Locally, Checkov 3.4.14 found nothing in the Dockerfile and the two workflows.
- **The demo image's base layer is pinned to a digest,** and its freshness is whatever Trivy says on the day. "Clean" for the demo service means no flagged code and a clean lockfile, not zero OS-package findings.
- **Targets are not scanned here.** The benchmark in `PREREG.md` owns every scan of NodeGoat, DVNA, PyGoat and WebGoat. Scanning them in CI would produce unregistered runs, and for DVNA it would break the held-out rule. `ci.yml` only fetches the three non-held-out targets to check that my recorded ground-truth locations still exist.
- The CodeQL job uses the action's own bundled CLI, not the 2.27.6 I use for the benchmark. It scans my demo service and is not part of any benchmark number.
- **Branch protection is a repository setting, not code.** `main` requires the `gate` job (security workflow) and the `checks` job (ci workflow) to pass, and the rule applies to administrators too, so I merge through pull requests like anyone else. An administrator can still switch the rule off. Pull request #2 is the demonstration: it adds a command injection to the demo service and GitHub refuses the merge.
- **CodeQL's missing-rate-limiting rule blocks.** Since the fix below, `js/missing-rate-limiting` (score 7.5) is graded high, so a new Express route that does expensive work without a rate limiter fails the gate. I keep it blocking on purpose.
- **A bug the demonstration found.** CodeQL keeps each query's `security-severity` in the SARIF `tool.extensions` (one per query pack), not in `tool.driver`, and gives its results no level. The first version of the gate read only the driver, so every CodeQL finding fell back to medium and could never block: the demonstration pull request's command injection (CodeQL score 9.8) was graded medium and the merge was blocked only because Semgrep flagged the same line. The gate now reads rules from the driver and every extension, and `scripts/test_gate.py` has a case with this exact layout.
