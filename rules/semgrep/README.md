# Own Semgrep rules (JavaScript / Node / Express)

I wrote these on NodeGoat only (the dev app). I did not read or run anything from the held-out app while writing them. Each rule file has a sibling `.js` test file with the same base name, using `// ruleid:` for true positives and `// ok:` for safe variants. They are offline custom rules: no registry rulesets are involved.

There are 21 rules in 10 files, each with a same-named test file. A run over the whole directory races on a settings file on Windows, so I test one rule file at a time:

```
.venv/Scripts/python.exe scripts/test_semgrep_rules.py
```

which runs `semgrep --test --metrics=off --disable-version-check --config <rule>.yaml <rule>.js` for each pair.

The rules are meant to be general Express/Mongo/Node idioms, not tied to NodeGoat file or variable names. Taint rules use `req.body`, `req.query`, `req.params`, `req.headers` and `req.cookies` as sources. Each rule sets `extra.metadata.cwe` as a list with the CWE number in the text.

| File | Rule ids | CWE | What it covers |
|---|---|---|---|
| `js-code-injection.yaml` | `appsec-js-code-injection-eval` | 95 | Request data into `eval`, `new Function`, string `setTimeout`/`setInterval`, `vm.*`. Sanitisers: `parseInt`, `Number`, `JSON.parse`. |
| `nosql-injection.yaml` | `appsec-js-nosql-where-tainted`, `appsec-js-nosql-where-dynamic-string`, `appsec-js-nosql-operator-injection` | 943 | Request data as a `$where` value; `$where` built by template literal or concatenation; request objects used directly as a Mongo filter. |
| `xss.yaml` | `appsec-js-xss-template-autoescape-disabled`, `appsec-js-xss-response-write-tainted` | 79 | `autoescape: false` / `noEscape: true`; request data, or a fetched response body, written with `res.send/write/end` without encoding. |
| `open-redirect.yaml` | `appsec-js-open-redirect` | 601 | Request data into `res.redirect` / `res.location`. |
| `ssrf.yaml` | `appsec-js-ssrf` | 918 | Request data as the URL for needle, request, http(s), axios, fetch, got, superagent. |
| `redos.yaml` | `appsec-js-redos-nested-quantifier` | 1333 | Regex literals and `new RegExp("...")` with a quantified group that contains a quantifier. |
| `express-session.yaml` | `appsec-js-session-cookie-not-secure`, `...-secure-false`, `...-httponly-false`, `appsec-js-session-no-expiry`, `appsec-js-session-secret-hardcoded`, `appsec-js-session-fixation-no-regenerate` | 614, 1004, 613, 798, 384 | express-session options and login code. |
| `express-helmet.yaml` | `appsec-js-express-no-helmet`, `appsec-js-express-x-powered-by-enabled` | 693, 16 | `express()` app that never has helmet loaded and applied to it (require or import, either order), and never disables `x-powered-by`. |
| `express-csrf.yaml` | `appsec-js-express-post-route-no-csrf` | 352 | `post/put/patch/delete` route registered in a scope that loads no CSRF module (csurf, csrf, csrf-csrf, lusca, tiny-csrf, csrf-sync). |
| `secrets-logging.yaml` | `appsec-js-hardcoded-credential`, `appsec-js-console-log-secret`, `appsec-js-plaintext-sensitive-storage` | 798, 532, 312 | Secret-named properties with literal values (no spaces); config or secret-named variables passed to `console.*`; objects with a password or SSN field inserted without hashing. |

## Limits

- Taint is intra-procedural and per file. A source in a route handler and a sink in a data-access module in another file are not connected. This is why `$where` fed through a DAO is caught only by the pattern-based `...-dynamic-string` rule, and why a request value passed to `findOne` in another module is missed.
- Receiver names are matched by regex, so renamed receivers lose recall: request is `req|request`; response is `res|response|resp|reply`; route registration is `app|server|api|router|*Router|*Routes`; HTTP clients are listed by name (needle, request, http, https, axios, fetch, got, superagent); session factories are `session|expressSession|exSession|cookieSession`.
- Sanitisers are shallow: `parseInt`/`Number`, `String()`, a few HTML encoders for XSS, a constant path or host prefix for redirect and SSRF. I removed `encodeURIComponent` and `escape` from the XSS sanitisers because they do not protect attribute contexts. I do not model host allow-lists.
- File-level heuristics: the helmet, x-powered-by and CSRF rules look at one file. Helmet counts only when it is loaded and applied with `app.use(...)` to the same app variable. CSRF middleware counts only when it is required in the same block as the route and before it. If protection lives in another module they are false positives, so their confidence is LOW.
- The CSRF rule reports one finding per route, so a file with many routes gives many findings for one root cause.
- `appsec-js-session-cookie-httponly-false` only flags an explicit `httpOnly: false`, because express-session defaults to HttpOnly.
- `|safe` and unescaped output inside HTML templates are not visible to a JavaScript rule; I only cover the engine configuration and `res.send/write/end`.
- The ReDoS rule matches the textual shape of nested quantifiers. It flags some harmless patterns and misses polynomial cases such as overlapping `\S+@\S+` groups.
- The hard-coded credential rule is name-based and requires a value of 6 or more characters with no whitespace, so it ignores UI strings but also misses passphrases with spaces. Seed data and test fixtures still trigger it.
- Plaintext storage covers `password`, `passwd` and `ssn` fields reaching `insert*`, `save` or `create` in the same file. A value counts as hashed when it is a direct call to a hash function or a variable assigned earlier, in the same block, from bcrypt, bcryptjs, argon2, crypto, scrypt or a function named `hash`/`hashPassword`. A hash obtained any other way is a false positive.
- `appsec-js-console-log-secret` is CWE-532, which is outside every NodeGoat class set in my ground truth, so under the registered matching its findings count as unmatched.
- A few sinks come from general knowledge and not from NodeGoat: the `vm.*` calls, `setImmediate`, `got`, `superagent`, `axios`, `fetch`, the handlebars `noEscape` option and the CSRF module list.
- Known-vulnerable dependency versions are left to SCA.
