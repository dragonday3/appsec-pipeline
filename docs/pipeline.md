# Pipeline

I run six scanners on every pull request and every push to `main`, then one gate job decides whether the change can merge. The workflows are `.github/workflows/security.yml` (scanners and gate) and `.github/workflows/ci.yml` (my own tests).

## What runs

| Job | Tool | What it looks at | Output |
|---|---|---|---|
| `semgrep` | Semgrep 1.188.0, `p/default` plus `rules/semgrep` | all source in this repo | SARIF |
| `codeql` | CodeQL (JavaScript/TypeScript, `security-extended`), via the pinned `codeql-action` | the demo service | SARIF |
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
- I linted both workflows with `actionlint` 1.7.12 and Checkov scans them as well.

## How the gate decides
`scripts/gate.py check` reads every SARIF file and builds a fingerprint per finding: tool, rule, file, the text of the flagged line and the message. The line number is not part of it, so a finding that only moved is not new. A finding is **new** if its fingerprint is not in `baseline/baseline.json`.

Severity comes from the numeric `security-severity` when the tool gives one (9 and up is critical, 7 and up is high), otherwise from the SARIF level (error is high, warning is medium, note is low). The gate fails when a new finding is high or critical. New medium and low findings are listed but do not block.

The gate **fails closed**: no SARIF at all, an unparsable file, or a required scanner (`semgrep,codeql,gitleaks,osv-scanner,trivy,checkov`) that produced no run all fail the job. A scanner that crashes cannot turn the gate green.

`baseline/baseline.json` holds the findings that already existed when I switched the gate on. I create it with `gate.py baseline` from the SARIF of a run on `main`, and I review it before committing. `py -3.10 scripts/test_gate.py` checks the gate itself: a moved finding passes, a new high fails, a new low passes, a 9.8 score blocks even at level `note`, and each fail-closed case fails.

## Limits
- **The gate is only as good as the scanners.** It catches what these tools catch. My benchmark shows how much that is on known-vulnerable apps, and it is not everything.
- **A one-line edit to a baselined finding looks new**, because the flagged line is part of the fingerprint. That errs towards blocking.
- **Inline suppressions** (`// nosemgrep`) remove a finding from the SARIF, so a pull request can hide a finding that way. The gate prints how many results carry a suppression, and a reviewer sees the comment in the diff. Nothing stops a reviewer from missing it.
- **Checkov reports no severity of its own**, so the gate falls back to the SARIF level and a new Checkov finding at level error blocks. I run it with `--soft-fail` so that its own exit code does not decide anything: the gate does. Locally, Checkov 3.4.14 found nothing in the Dockerfile and the two workflows.
- **Targets are not scanned here.** The benchmark in `PREREG.md` owns every scan of NodeGoat, DVNA, PyGoat and WebGoat. Scanning them in CI would produce unregistered runs, and for DVNA it would break the held-out rule. `ci.yml` only fetches the three non-held-out targets to check that my recorded ground-truth locations still exist.
- The CodeQL job uses the action's own bundled CLI, not the 2.27.6 I use for the benchmark. It scans my demo service and is not part of any benchmark number.
- The branch-protection rule that makes `gate` a required check is a repository setting. It is not in the code, so I list it in the final report.
