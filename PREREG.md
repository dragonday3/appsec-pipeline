# Pre-registration

Registered in the first commit of this repo, before I did any code review, wrote any rule or ran any scanner. The push date and the `prereg-v1` tag are the registration record. This commit contains zero review or scan results.

## What I am measuring
Method and tool coverage on known-vulnerable code, not discovery. These are training apps with public answers, so I call my results "reproduced" or "found by method", never "discovered".

**AI-prior disclosure.** An AI assistant drafts parts of my analysis, rules and text, and it has very likely seen these apps' public write-ups and solutions. I treat that as contamination of any claim about novelty. I do not claim novelty, only an honest comparison of tools and methods on the same code, with a held-out split to limit rule overfitting.

## Targets and split (commits in `DATA/targets.yml`)
| App | Language | Role |
|---|---|---|
| NodeGoat | JavaScript | **Dev** for the own-rule track |
| DVNA | JavaScript | **Held-out** for the own-rule track, evaluated once |
| PyGoat | Python | Manual review and default-tool benchmark only |
| WebGoat, 8-lesson subset | Java | Manual review and default-tool benchmark only |

Rules are per-language, so an own-rule held-out claim is only valid within one language. I make it for JavaScript only. For PyGoat and WebGoat I claim no own-rule generalisation. An optional Python own-rule track (PyGoat dev, another held-out app) would be registered in a separate document before any work on it.

## Held-out hygiene (DVNA)
- Before the registered run I do not review, read or grep DVNA source. Its ground truth comes only from the upstream vulnerability list (class level, `DATA/ground-truth/dvna.yml`). `scripts/fetch_targets.py` clones DVNA to disk like the other targets, and I do not open it.
- Disclosure: when choosing DVNA I saw the repo's file names, its README, and the names of the files under `docs/` (including `docs/SUMMARY.md`, which gave me the class list). I did not open `docs/solution/*` or any source file.
- Default-tool runs on DVNA happen in the same registered run as my own rules.
- **Own rules are written on NodeGoat only.** Before the DVNA run I tag the rule files in git and record their SHA-256 hashes in `run.json`. They do not change afterwards.
- **Run validity is objective.** A run is INVALID only if: a tool exits non-zero, its SARIF output is missing or unparsable, or a tool version differs from `tools.lock`. I decide validity before opening any findings. A zero-finding or low-recall run is valid. An INVALID run stays in the repo with its reason, and I may re-run once for the same cause. The first valid run is the headline.
- I do not tune rules after seeing held-out results. Any later change is reported as a separate, labelled, post-hoc result, and the registered run stays the headline.

## Ground truth and matching (fixed before any tool runs)
- **Classes:** the `classes` lists in `DATA/ground-truth/*.yml`, with my class-to-CWE mapping fixed in this commit. PyGoat classes with `cwe: null` are excluded from scoring by this rule. I report their findings unscored.
- **Dev apps** (NodeGoat, PyGoat, WebGoat subset): location truth is my manual review (file:line of sink, CWE). I commit the dev ground-truth locations before the first scanner run.
- **Held-out app (DVNA):** unit = (CWE in the class's set + file or route). A "route" is an Express route path, from upstream solution text. Classes with no single file use a fixed unit: DV-A9 is `package.json`, DV-A10 is the file where logging is absent, as named by the solution text. Procedure: (1) all tool output is frozen and its SHA-256 hashes are written to `run.json`; (2) I commit `run.json`; (3) only then I open the upstream solutions and write location truth, **without opening any tool output**; (4) scoring runs on the frozen output. A flaw the solutions do not cover stays class-level only and is reported as unlocated.
- **CWE of a finding:** read from the tool's own metadata: Semgrep `extra.metadata.cwe`, CodeQL SARIF rule tags `external/cwe/cwe-NNN`, SonarQube rule CWE tags. A finding with no CWE is unmatched, and it counts as an FP unless it is a duplicate of a matched flaw.
- **Assignment:** one finding matches at most one ground-truth flaw, and a flaw is matched by at most one finding. Candidates need the same file, a CWE in the flaw's class set, and (dev apps) a line within ±5 of the recorded sink. Assignment is greedy by smallest line distance, ties broken by lowest flaw id. For DVNA, ties go to the lowest flaw id and then the earliest finding in SARIF order.
- **Duplicates:** a finding is a duplicate if it is unmatched, has the same file and CWE, and lies within ±5 lines of a matched finding. Duplicates are not FP. I report them separately as "findings per TP".
- **Extra TP:** an unmatched, non-duplicate finding is an FP unless I triage it as a real flaw. I triage the pooled unmatched findings of all tools with the tool name hidden, before scoring. Criterion: attacker-controlled input reaches the sink with no effective sanitisation, shown by a source→sink trace. Extra TPs enter the numerator of precision and never the recall denominator.
- **Metrics:** recall = TP / (TP + FN). Precision = (TP + extra TP) / (all non-duplicate findings). The headline is micro (all flaws pooled per app). I also report per-class numbers. Dev numbers are labelled dev.
- **SCA and secrets:** only DV-A9 and NG-A9 count SCA output, with the matching CWE class. Secrets scanning is reported but not scored.
- **Registration date:** the date I push this commit. I record the pushed commit SHA in the first tag, `prereg-v1`.

## Compared tools
Semgrep CE with its default rulesets, CodeQL default query suites (security-extended is reported separately), SonarQube Community Build only if free RAM allows (I need about 2 GB free; otherwise I skip it and say why in the report), and my own Semgrep rules + CodeQL queries (JavaScript only). Commercial tools (Fortify, Checkmarx and others) are not used. The free tools are proxies, and I claim no commercial-tool experience.
**Versions:** none of these is installed at registration time. I will commit a `tools.lock` before the first benchmark run, and I will not change it between the dev and held-out runs. It pins rule content as well as binaries: the Semgrep rules repo commit (or the SHA-256 of each fetched pack, so I copy nothing) and the CodeQL query-pack versions (for example `codeql/javascript-queries@x.y.z`). I check the licence of any rule set before I redistribute any part of it.

## Contamination of the default tools
NodeGoat and DVNA are famous. The default Semgrep and CodeQL rules may have been written or tested against them, so default-tool recall on these apps may be optimistic. I report any comparison with that caveat, and I do not claim that my rules beat either tool without it.

## How I designed the own rules
I wrote the rules from the NodeGoat review only, and I never opened DVNA. Rule design also drew on general knowledge of Node, Express and common vulnerability patterns, including an AI assistant's knowledge of public rule sets. A few sinks (for example `vm.*` and `setImmediate`) come from that general knowledge, not from NodeGoat. I treat this as another form of the contamination described above, and it means my own-rule recall on DVNA does not measure rules designed in isolation from public rule knowledge.

## Headline
Own-rule recall and precision on held-out DVNA, against Semgrep CE defaults and CodeQL defaults on the same app with the same matcher. Everything else is supporting or dev data.

## Deviations
Any change to this document after the first push is listed here with the date and the reason.

- 2026-12-06, before any scan result existed: added the rule-content pinning requirement to `tools.lock` and the contamination paragraph above. Both only tighten the protocol.
- 2026-12-06, after the manual review and before any scanner ran: widened two PyGoat CWE sets in `DATA/ground-truth/pygoat.yml`: PG-CMD +95 (the lab uses `eval`) and PG-SSRF +22 (the lab's second flaw is path traversal). The manual review showed these two documented flaws had a true CWE outside the registered set. I made the change without any tool output. I considered widening PG-SECMIS to 489 and 798 and decided against it: no documented flaw needs them, and they would only let extra findings match a documented class.
- 2026-12-06, before any scan of a default or own ruleset on a held-out app: added the section "How I designed the own rules" above. It only adds a disclosure.
