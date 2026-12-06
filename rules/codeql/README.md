# Own CodeQL queries (JavaScript)

I wrote these on NodeGoat only. They are general Express and MongoDB idioms, not tied to NodeGoat names, and they are meant to be run unchanged on other JavaScript apps. This set has 6 queries.

The CodeQL CLI (2.27.6) is subject to the GitHub CodeQL Terms and Conditions, and I use it only to analyse open-source code. The query packs it loads (`codeql/javascript-all` 3.0.2, used as a library) are published under MIT or Apache-2.0 licences. My own queries here are covered by the repository licence.

| Query | CWE | Kind | What it flags | Limits |
|---|---|---|---|---|
| `NeedleSsrf` | 918 | path | Request data reaching the URL of `needle.get/post/put/patch/delete/head/request` (the library's own SSRF sinks are included too). | Only `needle` method forms (and the receiver must be the `needle` module import, under any variable name) are added. Numeric conversion is the only extra barrier, no allow-list recognition. |
| `MongoWhereInjection` | 943, 94 | path | Request data written to a `$where` property (object literal or assignment). | Flow must be visible to CodeQL. Calls through object methods can break it. Operator injection (`{"$ne": ...}`) is not covered. |
| `SessionFixationOnLogin` | 384 | problem | A route handler assigns an identity field on `req.session` (whole-name match: `user`, `userId`, `uid`, `account(Id)`, `login`, `auth`, `principal`, `admin`, `isAdmin`, `loggedIn`, `authenticated`) with no `req.session.regenerate` before it. | Name list, so `userAgentSeen` or `loginAttempts` are not flagged, but a custom name like `member` is missed. It does not check that the handler is a login, and it misses writes made in helper functions outside the handler. Order: a regenerate call counts only if the write is inside its callback or the call can reach the write in the control flow graph, so a regenerate after the write still alerts. Reachable is weaker than dominating, so a regenerate in one branch suppresses the alert. The receiver must be `<request>.session`, where the request is the handler's request parameter. |
| `SessionCookieFlags` | 614, 1004 | problem | `express-session` options with no `cookie.secure`, `secure: false`, or `httpOnly: false`. | Options built elsewhere and passed as an opaque value are not seen. It flags HTTP-only deployments too, so precision is medium. |
| `HardcodedSessionSecret` | 798 | problem | A string literal (also through constants, imported config and `cookie-parser` secret arrays) used as the secret of `express-session`, `cookie-session` or `cookie-parser`. | A literal default that is overridden at run time still counts. The alert text never contains the secret value. |
| `SwigAutoescapeDisabled` | 79 | problem | `autoescape: false` in `swig` or `nunjucks` setup. | Per-template `{% autoescape false %}` and `|safe` filters are not read. |

## Layout and tests

- `queries/` holds the queries, `test/<Name>/` holds a hand-written `test.js` with vulnerable and safe variants, a `.qlref` and the `.expected` file.
- Run from this folder: `codeql test run --threads=1 test`. All six pass. Each test has positives with other variable, route and receiver names, and negatives that only the intended logic can keep silent (no literal-only cases).
- The first compile of the JavaScript library is slow (about 9 minutes with 1.5 GB of RAM), later runs use the cache.
- Test databases (`*.testproj`) are deleted after a run and are not kept in the repository.

## Not covered

Eval-based code injection, open redirect, CSRF middleware and helmet checks are not in this set. For those I rely on the default queries.
