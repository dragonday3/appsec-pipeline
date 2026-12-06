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
- 2026-12-07, before any benchmark run (the commit that adds `tools.lock`, `DATA/benchmark.yml`, `scripts/bench_run.py`, `scripts/score.py` and the tag `rules-frozen-v1`). These clarify the protocol. None of them looks at a result.
  1. **Exact rulesets.** "Semgrep CE default rulesets" is the registry pack `p/default`, fetched once as a file whose SHA-256 is in `tools.lock` and which I do not redistribute. "CodeQL default" is each language's `*-code-scanning.qls` suite and "extended" is `*-security-extended.qls`, from the pack versions in `tools.lock`. Own rules are `rules/semgrep` and `rules/codeql/queries`, pinned by the file hashes in `tools.lock`.
  2. **SonarQube Community Build is not run.** About 2 GB of RAM was free, which is below the margin it needs next to Docker and the JVM. This is the "otherwise I skip it" case above.
  3. **Scope.** NodeGoat, DVNA and PyGoat: every finding in the repository counts. WebGoat: only findings under the eight lesson directories listed in `DATA/benchmark.yml` count, because the ground truth covers only those. Findings elsewhere in WebGoat are reported as out of scope and are not FP.
  4. **Triage.** Blind triage of unmatched findings is done for NodeGoat and DVNA only (the JavaScript own-rule track). For PyGoat and WebGoat I do no extra-TP triage, so their precision is reported only as a lower bound: documented true positives plus the extra true positives I recorded during the manual review (before any scan), divided by all in-scope non-duplicate findings. Recall is the primary number for those two apps.
  5. **Matcher details.** Extras recorded during the manual review (`kind: extra`) take part in matching like documented flaws, but a matched extra with verdict TP enters only the precision numerator, and one with verdict FP is an FP. On an equal line distance a documented flaw wins over an extra, then the lowest flaw id wins. A finding without a CWE can be a duplicate only by position: same file and within 5 lines of a matched finding. A CodeQL or Semgrep result with no CWE tag counts as unmatched, as registered above.
  6. **No SCA tool in the compared set.** NG-A9 and DV-A9 (known-vulnerable components) therefore show as misses for every compared tool. OSV-Scanner and Trivy run in the CI pipeline and are not part of this benchmark.
  7. **In-sample dev numbers.** I wrote the own rules while looking at NodeGoat and ran them on it during development, before this commit. The NodeGoat numbers for my own rules are therefore in-sample and optimistic, and I label them so. They are not the headline. I do not change the rules or `tools.lock` after the dev run, whatever it shows.
  8. **Runs.** The dev run is `dev-1` (NodeGoat, PyGoat, WebGoat). The registered held-out run is `heldout-1` (DVNA, all tools in one run). CodeQL runs with one thread and 1500 MB. A CodeQL step that fails for lack of memory is an INVALID run for that tool and app, reported as such.
- 2026-12-07, after `dev-1` and before `heldout-1`. These are non-scoring changes to the runner. `tools.lock` and the own rules are unchanged since `rules-frozen-v1`.
  1. **Output scrubbing.** Before raw SARIF is committed, `bench_run.py` rewrites it: the local home directory becomes `~`, the repository and tools directories become `<repo>` and `<tools>`, and the value of any Stripe-style key (regex `\b((?:sk|rk|pk)_(?:live|test))_[0-9A-Za-z]{8,}`, replacement `\1_REDACTED`) is replaced, because GitHub push protection blocked the first push of `dev-1` (PyGoat's sample key, quoted in a snippet) and the string belongs to a training app. `run.json` records `sarif_sha256_raw` (the hash of the file exactly as the tool wrote it) and `sarif_sha256` (the committed file), so the rewrite is reproducible from the raw output. No finding is added, removed or moved. I applied it to `dev-1` after the run and the runner applies it to every later run.
  2. **Portable tool paths.** The first benchmark commit hardcoded the paths of my tool directories in `scripts/bench_run.py` and `scripts/make_tools_lock.py`. They now read `APPSEC_TOOLS`, `CODEQL`, `APPSEC_DB_ROOT` and `APPSEC_REGISTRY_PACK`, with defaults under `./_tools`, and `scripts/check_no_local_paths.py` (a CI step) fails on drive or user-profile paths in tracked files. The old paths stay in the public history of the first benchmark commit.
- 2026-12-07, after `dev-1` and before `heldout-1`: in `dev-1` the two WebGoat CodeQL runs (default and security-extended) exited 99 because CodeQL ran out of Java heap at the registered 1500 MB. They stay in the record as INVALID. Under the INVALID-run policy I re-run those two once for the same cause as `dev-1b` with `--ram 2400` (about 3 GB was free), one thread, everything else identical. If `dev-1b` fails too, the WebGoat CodeQL cells are reported as not completed. The 1500 MB setting stays for every other run.
  3. **Command strings in `run.json`.** `run.json` recorded the full tool and database paths in its `cmd` fields. They are scrubbed with the same `<tools>` and `<repo>` rule (for `dev-1` after the run, for later runs by the runner), and the path check's regex was fixed because it missed backslash paths. `run.json` is not itself hashed, so nothing scored depends on it.
