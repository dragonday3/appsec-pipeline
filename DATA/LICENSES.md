# Licences of the targets and tools

I do not vendor any target. `scripts/fetch_targets.py` clones each one at its pinned commit into `targets/`, which is git-ignored. My own work in this repo is MIT (see `LICENSE`).

| Target | Licence | Source of the licence | Note |
|---|---|---|---|
| OWASP NodeGoat | Apache-2.0 | `LICENSE` at the pinned commit | Analysis only, nothing copied. |
| DVNA (appsecco) | MIT | `LICENSE` at the pinned commit | Analysis only, nothing copied. |
| PyGoat | MIT | `LICENSE.md` at the pinned commit | Analysis only, nothing copied. |
| WebGoat | GPL-2.0-or-later | `LICENSE.txt` at the pinned commit | Analysis only. Copying WebGoat code into this repo would impose GPL terms, so I link to file:line instead of pasting code. |

Tools I run are free ones: Semgrep CE (LGPL-2.1 engine, rules under their own licences), CodeQL CLI, gitleaks, OSV-Scanner, Trivy, Syft, Checkov, SonarQube Community Build. CodeQL CLI is used only for analysis of open-source code, as its terms allow. I do not use Fortify, Checkmarx or any commercial scanner. The free tools are proxies for the same workflow, and I make no claim of commercial-tool experience.
