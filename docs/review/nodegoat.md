# NodeGoat manual review

Commit `c5cb68a7084e4ae7dcc60e6a98768720a81841e8`, dev split. I read `server.js`, every file under `app/routes`, `app/data`, `config`, `artifacts`, the non-tutorial views, `package.json` and `Dockerfile` in full. I excluded `node_modules`, tests and the tutorial HTML text. Class list and fixed CWE sets are in `DATA/ground-truth/nodegoat.yml`; machine-readable locations are in `DATA/ground-truth/nodegoat-locations.yml`.

Criterion: a flaw counts when attacker-controlled input reaches the sink with no effective sanitisation, shown by a trace I made in the source. I read code only and ran nothing, so I say "found by method", not "discovered". Line numbers are 1-based and were checked against the files.

Conventions: one entry per distinct sink line (the three `eval` calls are three entries). `NG-A8-01` is the global root cause and `NG-A8-02..05` are the vulnerable endpoints; they share one fix. Extras are marked EXTRA with a TP or FP verdict. Some extras use CWEs outside the fixed class sets (117, 204, 209, 321, 532). I left the fixed sets unchanged and list those flaws as extras.

## Summary

| Class | Documented | Extra TP | Extra FP |
|---|---|---|---|
| NG-A1 | 4 | 2 | 0 |
| NG-A2 | 5 | 2 | 0 |
| NG-A3 | 5 | 4 | 2 |
| NG-A4 | 1 | 0 | 0 |
| NG-A5 | 3 | 2 | 0 |
| NG-A6 | 3 | 2 | 0 |
| NG-A7 | 2 | 0 | 0 |
| NG-A8 | 5 | 0 | 0 |
| NG-A9 | 5 | 0 | 0 |
| NG-A10 | 1 | 0 | 0 |
| NG-REDOS | 1 | 1 | 0 |
| NG-SSRF | 1 | 0 | 0 |

Classes with no instance of one of their CWEs: SQL injection (CWE-89) has no instance because the app has no SQL; CWE-327 and CWE-311 have no active instance (the AES/bcrypt code is commented out); CWE-1004 has no instance because express-session sets HttpOnly by default; CWE-863 and CWE-285 have no separate instance beyond NG-A4-01 and NG-A7-01/02. Every one of the 12 classes has at least one real instance.

Not reported: the `needle 2.2.4`, `mongodb` and `helmet` versions, because I did not check them against an advisory source. `/logout` over GET and the absence of login throttling are noted but not scored.

## NG-A1: A1 Injection

### NG-A1-01 SSJS injection via eval, preTax

- Class: NG-A1; CWE: 95; route: POST /contributions
- Source: `req.body.preTax` (contributions.js:32)
- Sink: `eval(req.body.preTax)` (contributions.js:32)

```text
POST body preTax --> eval() --> server-side JS execution
```

Why: The form field goes straight into `eval`. I traced no validation before it; the `isNaN` checks at line 47 run after evaluation. A payload such as `process.exit()` or `require('child_process')...` runs with the app's privileges.

Fix: `const preTax = parseInt(req.body.preTax, 10);`

### NG-A1-02 SSJS injection via eval, afterTax

- Class: NG-A1; CWE: 95; route: POST /contributions
- Source: `req.body.afterTax` (contributions.js:33)
- Sink: `eval(req.body.afterTax)` (contributions.js:33)

```text
POST body afterTax --> eval() --> server-side JS execution
```

Why: Same pattern as the previous entry on the second field; separate sink line, same missing validation.

Fix: `const afterTax = parseInt(req.body.afterTax, 10);`

### NG-A1-03 SSJS injection via eval, roth

- Class: NG-A1; CWE: 95; route: POST /contributions
- Source: `req.body.roth` (contributions.js:34)
- Sink: `eval(req.body.roth)` (contributions.js:34)

```text
POST body roth --> eval() --> server-side JS execution
```

Why: Third eval sink in the same handler, no sanitisation between the body and `eval`.

Fix: `const roth = parseInt(req.body.roth, 10);`

### NG-A1-04 NoSQL injection through $where

- Class: NG-A1; CWE: 943; route: GET /allocations/:userId
- Source: `req.query.threshold` (allocations.js:20-21)
- Sink: `$where` string built with template literal (allocations-dao.js:78), executed by `find()` at line 86

```text
?threshold --> getByUserIdAndThreshold(userId, threshold) --> `$where: "... stocks > '${threshold}'"` --> MongoDB server-side JS
```

Why: `threshold` is concatenated into a JavaScript expression run inside MongoDB. A value like `1'; return 1 == '1` closes the quote and changes the predicate (dumping other users' allocations), and `0';while(true){}'` hangs the DB. `userId` is safe here because `parseInt` makes it a number.

Fix: `const t = parseInt(threshold, 10); if (!(t >= 0 && t <= 99)) throw new Error('bad threshold'); return { userId: parsedUserId, stocks: { $gt: t } };` (no `$where`)

### NG-A1-05 (EXTRA, TP) Log injection

- Class: NG-A1; CWE: 117; route: POST /login
- Source: `userName` from `req.body` (session.js:55)
- Sink: `console.log("...invalid user: ", userName)` (session.js:64)

```text
POST userName with CRLF --> console.log --> forged log lines
```

Why: The unsanitised name is written to the log; the app's comments (session.js:66-80) call this A1-3. CWE-117 is not in the fixed A1 set, so it is an extra.

Fix: `userName.replace(/[
]/g, '_')` before logging

### NG-A1-06 (EXTRA, TP) NoSQL operator injection in login lookup

- Class: NG-A1; CWE: 943; route: POST /login
- Source: `userName` from a JSON body (bodyParser.json, server.js:71; session.js:55)
- Sink: `findOne({userName: userName})` (user-dao.js:91-93)

```text
{"userName":{"$regex":"^a"}} --> findOne --> operator injection
```

Why: An object value is passed to the query unchecked. The password is still compared with `===` (user-dao.js:61), so this does not bypass login by itself, but it selects accounts by pattern and, with the two different error texts (NG-A2-06), enumerates users. Impact is limited.

Fix: `if (typeof userName !== 'string') return reject`

## NG-A2: A2 Broken Auth and Session Mgmt

### NG-A2-01 Weak password policy

- Class: NG-A2; CWE: 521; route: POST /signup
- Source: `password` from `req.body` (session.js:196)
- Sink: `PASS_RE = /^.{1,20}$/` accepts any 1-20 characters (session.js:144, used at 171)

```text
signup password --> PASS_RE (length only) --> stored
```

Why: The only rule is length 1 to 20, so `a` is accepted. The error text at line 172 promises 8 to 18 characters with mixed case and digits, which the code does not enforce.

Fix: `const PASS_RE = /^(?=.*\d)(?=.*[a-z])(?=.*[A-Z]).{8,64}$/;`

### NG-A2-02 Session fixation on login

- Class: NG-A2; CWE: 384; route: POST /login
- Source: session id cookie chosen/known before login (session middleware, server.js:78)
- Sink: `req.session.userId = user._id` without regenerating the session (session.js:116)

```text
attacker-planted sid --> victim logs in --> same sid now authenticated
```

Why: Login keeps the pre-login session id and only adds `userId`. If an attacker fixes the id in the victim's browser first, they hold an authenticated session afterwards. Signup does call `regenerate` (line 234), login does not.

Fix: `req.session.regenerate(() => { req.session.userId = user._id; res.redirect(...); });`

### NG-A2-03 No session expiry

- Class: NG-A2; CWE: 613; route: n/a
- Source: session middleware options (server.js:78-102)
- Sink: `session({...})` with no `cookie.maxAge`/expiry and `resave:true` (server.js:78-85)

```text
login --> session cookie (browser-session lifetime, no server-side expiry) --> never invalidated
```

Why: No idle or absolute timeout is configured, so a stolen session id stays valid until the store is cleared.

Fix: `cookie: { maxAge: 30*60*1000, httpOnly: true, secure: true }, rolling: true`

### NG-A2-04 Hard-coded session secret

- Class: NG-A2; CWE: 798; route: n/a
- Source: literal in source (all.js:8, also `cryptoKey` at all.js:9)
- Sink: `secret: cookieSecret` used to sign the session cookie (server.js:82)

```text
committed literal cookieSecret --> express-session signing --> forgeable session cookie
```

Why: Anyone with the repository knows the signing secret, so the session cookie signature gives no protection.

Fix: `cookieSecret: process.env.COOKIE_SECRET` (fail at start-up if unset)

### NG-A2-05 Default credentials in seed

- Class: NG-A2; CWE: 798; route: n/a
- Source: seed data literal `admin` / `Admin_123` (db-reset.js:18; `user1` at :27 and `user2` at :35 are the same issue)
- Sink: accounts created in the `users` collection and accepted by `validateLogin` (user-dao.js:57-94)

```text
seed script --> users collection --> login with published credentials
```

Why: The default admin and two users have known passwords in the repository, and the admin account reaches the benefits page.

Fix: generate random passwords at seed time and print them once; store only hashes

### NG-A2-06 (EXTRA, TP) User enumeration via error text

- Class: NG-A2; CWE: 204; route: POST /login
- Source: `userName` (session.js:55)
- Sink: distinct messages `Invalid username` (session.js:85) vs `Invalid password` (session.js:94)

```text
login attempt --> different error text --> account enumeration
```

Why: I traced two different responses depending on whether the user exists. CWE-204 is not in the fixed A2 set, so I list it as an extra; the app's own comments label it A2-2.

Fix: return the single `errorMessage` already defined at session.js:59 for both cases

### NG-A2-07 (EXTRA, TP) Hard-coded ZAP API key

- Class: NG-A2; CWE: 798; route: n/a
- Source: literal ZAP API key (development.js:6)
- Sink: exported in config and printed at start-up

```text
committed key --> config object --> reused by the test tooling
```

Why: Real but low impact: a development scanner key committed to source.

Fix: read from environment

## NG-A3: A3 XSS

### NG-A3-01 Template auto-escape disabled

- Class: NG-A3; CWE: 79; route: n/a
- Source: every request-derived template variable
- Sink: `swig.setDefaults({ autoescape: false })` (server.js:135-142)

```text
any user value --> swig template `{{ }}` --> raw HTML
```

Why: Output escaping is switched off globally, which is the root cause of every XSS entry below.

Fix: delete the override (swig default is `autoescape: true`)

### NG-A3-02 Reflected XSS, profile firstName

- Class: NG-A3; CWE: 79; route: POST /profile
- Source: `firstName` from `req.body` (profile.js:43)
- Sink: `firstNameSafeString = firstName` (profile.js:64) rendered raw at profile.html:41 (value attribute) and profile.html:78 (`href=`)

```text
POST firstName + bad bankRouting --> render(profile, firstNameSafeString) --> `value="{{..}}"` / `href="{{..}}"`
```

Why: On the validation-failure path the unencoded name is echoed into an attribute and an `href`. `"><script>` breaks out of the attribute and `javascript:...` works in the link. The name is not encoded for either context.

Fix: keep autoescape on and add `firstNameSafeURLString = encodeURIComponent(firstName)` for the href

### NG-A3-03 Stored XSS, user names in layout

- Class: NG-A3; CWE: 79; route: POST /signup
- Source: `firstName`/`lastName` from `req.body` (session.js:194-195), stored by addUser (user-dao.js:20-22)
- Sink: `{{firstName}} {{lastName}}` in the nav bar (layout.html:75), also benefits.html:51-52 and allocations.html:35

```text
signup name --> users collection --> layout.html header on dashboard/profile/contributions --> every viewer of the page
```

Why: Signup only checks length (session.js:140-143), so markup is stored and then rendered unescaped on each page that extends the layout.

Fix: enable autoescape and validate names against `^[\p{L} '-]{1,100}$`

### NG-A3-04 Stored XSS, profile fields

- Class: NG-A3; CWE: 79; route: GET /profile
- Source: `lastName`, `address`, `bankAcc`, `bankRouting`, `ssn`, `dob` from `req.body` (profile.js:43-49), stored by profile-dao.js:46-66
- Sink: `...doc` rendered into `value="{{lastName}}"` etc. (profile.html:45-66)

```text
POST /profile fields --> users.update($set) --> findOne --> render(profile) --> attribute context unescaped
```

Why: Stored values are re-emitted inside quoted attributes with no encoding; a stored `"` closes the attribute. Only `website` is encoded (see the FP entry below).

Fix: autoescape on; validate formats server-side

### NG-A3-05 Stored XSS, memos via marked

- Class: NG-A3; CWE: 79; route: POST /memos
- Source: `req.body.memo` (memos.js:13), stored by memos-dao.js:23
- Sink: `{{ marked(doc.memo) }}` unescaped (memos.html:31)

```text
POST memo --> memos collection --> marked() --> raw HTML on GET /memos for all users
```

Why: `marked.setOptions({sanitize:true})` (server.js:126) is the only defence and the app pins marked 0.3.5 (package.json:17). The app's own tutorial (a9.html) lists link payloads that get through that version. I did not execute them here, so this entry rests on that statement plus the unescaped sink; I rate it a documented flaw, not an independently confirmed one.

Fix: upgrade marked and pass the output through a sanitiser (DOMPurify/sanitize-html)

### NG-A3-06 (EXTRA, TP) Reflected XSS, login userName

- Class: NG-A3; CWE: 79; route: POST /login
- Source: `userName` from `req.body` (session.js:55)
- Sink: `userName: userName` re-rendered into `value="{{userName}}"` (session.js:83, login.html:110)

```text
POST userName (unknown user) --> render(login) --> attribute breakout
```

Why: Reflected into an attribute with autoescape off. No CSRF token on login, so a cross-site auto-submitting form delivers it.

Fix: autoescape on

### NG-A3-07 (EXTRA, TP) Reflected XSS, signup fields

- Class: NG-A3; CWE: 79; route: POST /signup
- Source: `userName`, `email` from `req.body` (session.js:192-193) copied into `errors` (session.js:201-204)
- Sink: `...errors` rendered at signup.html:75 and :102 (session.js:249; also :214)

```text
POST signup (failing validation) --> errors{userName,email} --> render(signup) --> attribute
```

Why: The length limit on userName does not block this: on failure the value is echoed anyway.

Fix: autoescape on

### NG-A3-08 (EXTRA, TP) Stored XSS reaching admin, benefit date

- Class: NG-A3; CWE: 79; route: POST /benefits
- Source: `req.body.benefitStartDate` (benefits.js:32), stored by benefits-dao.js:28
- Sink: `value="{{user.benefitStartDate}}"` on the admin page (benefits.html:57)

```text
any logged-in user POST /benefits (see NG-A7-02) --> users.benefitStartDate --> admin opens /benefits --> script runs as admin
```

Why: No date validation. Combined with the missing role check this lets a normal user plant script that runs in the admin's session.

Fix: validate `YYYY-MM-DD`; autoescape on

### NG-A3-09 (EXTRA, TP) Reflected XSS via fetched body

- Class: NG-A3; CWE: 79; route: GET /research
- Source: `req.query.url` + `req.query.symbol` (research.js:15)
- Sink: `res.write(body)` of the fetched body as HTML (research.js:18-25)

```text
?url=attacker-host --> needle.get --> response body --> res.write (text/html) in the app origin
```

Why: The body of whatever URL the attacker names is written back unescaped, so a crafted link runs the attacker's script on the app's origin.

Fix: do not proxy; if needed, escape and serve as text/plain

### NG-A3-10 (EXTRA, FP) website encoding (not exploitable)

- Class: NG-A3; CWE: 79; route: GET /profile
- Source: `doc.website` (profile.js:28)
- Sink: `encodeForHTML(doc.website)` then rendered in `value="{{website}}"` (profile.html:70)

```text
doc.website --> encodeForHTML --> attribute value
```

Why: The code comment claims a context mismatch, but `website` is not read from the body (profile.js:42-50) nor written by updateUser, and HTML-encoding also escapes quotes, which is correct for an attribute. I found no path for attacker data to this sink, so I call it a false positive.

Fix: none needed

### NG-A3-11 (EXTRA, FP) error object in template (not shown exploitable)

- Class: NG-A3; CWE: 79; route: n/a
- Source: `err` passed to `next(err)`
- Sink: `{{error}}` (error-template.html:11)

```text
driver error --> error.js:10 --> template
```

Why: The messages I can trace are fixed strings (allocations-dao.js:88) or driver errors. I could not show attacker text reaching the message, so I do not count this as XSS.

Fix: none needed

## NG-A4: A4 Insecure Direct Object Refs

### NG-A4-01 IDOR on allocations

- Class: NG-A4; CWE: 639; route: GET /allocations/:userId
- Source: `req.params.userId` (allocations.js:16-18)
- Sink: `getByUserIdAndThreshold(userId, ...)` queries by the URL id (allocations.js:23, allocations-dao.js:58,81-83)

```text
/allocations/<any id> --> find({userId}) --> another user's allocations
```

Why: The id comes from the URL and is never compared with `req.session.userId`, so any logged-in user reads any user's data by changing the number. Other handlers (profile, contributions) correctly use the session id.

Fix: `const { userId } = req.session;`

## NG-A5: A5 Security Misconfiguration

### NG-A5-01 Missing security headers

- Class: NG-A5; CWE: 693; route: n/a
- Source: n/a (response headers)
- Sink: helmet/nosniff blocks are commented out (server.js:38-65), so no CSP, frame, HSTS or nosniff headers

```text
every response --> no security headers
```

Why: No browser-side defence in depth: clickjacking, MIME sniffing and missing CSP are all open.

Fix: `app.use(helmet())`

### NG-A5-02 X-Powered-By enabled

- Class: NG-A5; CWE: 16; route: n/a
- Source: n/a
- Sink: `const app = express()` with `x-powered-by` left enabled (disable is commented at server.js:42)

```text
every response --> `X-Powered-By: Express`
```

Why: Discloses the framework.

Fix: `app.disable('x-powered-by')`

### NG-A5-03 Session cookie without Secure

- Class: NG-A5; CWE: 614; route: n/a
- Source: n/a
- Sink: session cookie options give no `secure` flag and keep the default `connect.sid` name (server.js:78-102)

```text
login --> Set-Cookie without Secure --> sent over plain HTTP
```

Why: The cookie can travel in clear text. I did not report CWE-1004: express-session sets HttpOnly by default, so the missing explicit option does not leave the cookie readable by script.

Fix: `cookie: { secure: true, httpOnly: true }`, `name: 'sessionId'`

### NG-A5-04 (EXTRA, TP) Development config is the default

- Class: NG-A5; CWE: 16; route: n/a
- Source: `NODE_ENV` unset
- Sink: falls back to `development` (config.js:5) which injects a livereload `<script src=http://...:35729>` into every page (development.js:9-13) and ZAP settings

```text
default env --> development config --> plain-HTTP script include on all pages
```

Why: A default start loads a third-party-style script over HTTP. Low severity, real in default run mode.

Fix: default to `production`

### NG-A5-05 (EXTRA, TP) Error text returned to client

- Class: NG-A5; CWE: 209; route: n/a
- Source: any error (e.g. driver message)
- Sink: `res.render('error-template', {error: err})` (error.js:10) prints the error text to the client; err.stack is logged to console only (error.js:8)

```text
failure --> 500 page with internal message
```

Why: Messages from the database layer reach the user. Low severity; the stack itself is not sent.

Fix: render a generic message

## NG-A6: A6 Sensitive Data Exposure

### NG-A6-01 Cleartext HTTP

- Class: NG-A6; CWE: 319; route: n/a
- Source: n/a
- Sink: `http.createServer(app).listen(...)` (server.js:145); the https alternative is commented out (server.js:149-155)

```text
browser <--plain HTTP--> app: passwords, SSN, session id
```

Why: All credentials and personal data cross the network in clear text.

Fix: use `https.createServer(opts, app)` or terminate TLS in front

### NG-A6-02 Sensitive data stored in clear

- Class: NG-A6; CWE: 312; route: POST /profile
- Source: `ssn`, `dob`, `bankAcc`, `bankRouting` from `req.body` (profile.js:45-49)
- Sink: stored as plain strings in `$set: user` (profile-dao.js:55-66, 81); encryption code is commented out (profile-dao.js:15-40, 67-76)

```text
profile form --> users collection (plaintext SSN/DOB/bank numbers)
```

Why: A database read exposes all of it. The tutorial fix is commented out. No active weak-cipher code exists, so I report no CWE-327 or CWE-311 instance separately.

Fix: encrypt with an authenticated cipher and a random IV/key from a secret store

### NG-A6-03 Plaintext password storage

- Class: NG-A6; CWE: 312; route: POST /signup
- Source: `password` from `req.body` (session.js:196)
- Sink: `password` stored as received (user-dao.js:25) and compared with `===` (user-dao.js:61)

```text
signup password --> users.password plaintext --> login string compare
```

Why: The app labels this A2-1. I placed it under NG-A6 because the fixed A2 CWE set has no cleartext-storage CWE while CWE-312 is in the A6 set. The hash code at user-dao.js:29 is commented out.

Fix: `bcrypt.hashSync(password, bcrypt.genSaltSync())` and `bcrypt.compareSync(input, stored)`

### NG-A6-04 (EXTRA, TP) Secrets printed to log

- Class: NG-A6; CWE: 532; route: n/a
- Source: config object (includes cookieSecret, cryptoKey)
- Sink: `console.log(util.inspect(config...))` (config.js:13)

```text
start-up --> logs contain session secret and crypto key
```

Why: Secrets are written to stdout/logs on every start.

Fix: do not log the config

### NG-A6-05 (EXTRA, TP) Private key committed

- Class: NG-A6; CWE: 321; route: n/a
- Source: committed RSA private key
- Sink: would be loaded by the https block (server.js:21-27)

```text
repo --> private key --> anyone can impersonate that cert
```

Why: A private key is committed. It is unused in the default run, so impact is limited to anyone who reuses it.

Fix: remove from the repo and rotate

## NG-A7: A7 Missing Function Level Access Control

### NG-A7-01 Admin page without role check

- Class: NG-A7; CWE: 862; route: GET /benefits
- Source: any logged-in session
- Sink: `app.get('/benefits', isLoggedIn, ...)` without `isAdmin` (index.js:55)

```text
normal user GET /benefits --> admin user list
```

Why: `isAdminUserMiddleware` exists (session.js:25) and is unused; the page only hides the menu link for non-admins (layout.html:48-66).

Fix: `app.get('/benefits', isLoggedIn, isAdmin, ...)`

### NG-A7-02 Admin update without role check

- Class: NG-A7; CWE: 862; route: POST /benefits
- Source: `userId`, `benefitStartDate` from `req.body` (benefits.js:31-32)
- Sink: `updateBenefits` runs for any logged-in user (index.js:56, benefits-dao.js:24-30)

```text
normal user POST /benefits --> update any user's benefit date
```

Why: State-changing admin function with no role check.

Fix: `app.post('/benefits', isLoggedIn, isAdmin, ...)`

## NG-A8: A8 CSRF

### NG-A8-01 CSRF (global)

- Class: NG-A8; CWE: 352; route: n/a
- Source: cross-site request carrying the victim's session cookie
- Sink: session middleware serves all routes with no CSRF middleware (csurf is commented out at server.js:104-113)

```text
attacker page --> auto-submitted form --> state change as the victim
```

Why: Root cause: no token check anywhere. Views even print `{{csrftoken}}` hidden fields (profile.html:73) but nothing generates or checks it.

Fix: `app.use(csurf())` and expose `req.csrfToken()` to templates

### NG-A8-02 CSRF POST /profile

- Class: NG-A8; CWE: 352; route: POST /profile
- Source: cross-site request carrying the victim's session cookie
- Sink: `POST /profile` handler registered without CSRF validation (index.js:48)

```text
attacker page --> auto-submitted form --> state change as the victim
```

Why: A forged form post changes the victim's data. Same root cause as NG-A8-01, listed per vulnerable endpoint. Login and signup have the same gap.

Fix: `app.use(csurf())` and expose `req.csrfToken()` to templates

### NG-A8-03 CSRF POST /contributions

- Class: NG-A8; CWE: 352; route: POST /contributions
- Source: cross-site request carrying the victim's session cookie
- Sink: `POST /contributions` handler registered without CSRF validation (index.js:52)

```text
attacker page --> auto-submitted form --> state change as the victim
```

Why: A forged form post changes the victim's data. Same root cause as NG-A8-01, listed per vulnerable endpoint. Login and signup have the same gap.

Fix: `app.use(csurf())` and expose `req.csrfToken()` to templates

### NG-A8-04 CSRF POST /benefits

- Class: NG-A8; CWE: 352; route: POST /benefits
- Source: cross-site request carrying the victim's session cookie
- Sink: `POST /benefits` handler registered without CSRF validation (index.js:56)

```text
attacker page --> auto-submitted form --> state change as the victim
```

Why: A forged form post changes the victim's data. Same root cause as NG-A8-01, listed per vulnerable endpoint. Login and signup have the same gap.

Fix: `app.use(csurf())` and expose `req.csrfToken()` to templates

### NG-A8-05 CSRF POST /memos

- Class: NG-A8; CWE: 352; route: POST /memos
- Source: cross-site request carrying the victim's session cookie
- Sink: `POST /memos` handler registered without CSRF validation (index.js:67)

```text
attacker page --> auto-submitted form --> state change as the victim
```

Why: A forged form post changes the victim's data. Same root cause as NG-A8-01, listed per vulnerable endpoint. Login and signup have the same gap.

Fix: `app.use(csurf())` and expose `req.csrfToken()` to templates

## NG-A9: A9 Components with Known Vulns

### NG-A9-01 Vulnerable marked version

- Class: NG-A9; CWE: 937; route: n/a
- Source: dependency manifest
- Sink: `"marked": "0.3.5"` (package.json:17); the manifest's own comment at line 26 says A9

```text
old marked --> user memos --> unsafe link/ReDoS handling
```

Why: I did not query an advisory database for this entry. The version is exact-pinned very old, and the app's tutorial (a9.html) documents a bypass of its sanitize option.

Fix: upgrade to a maintained release

### NG-A9-02 Unmaintained swig

- Class: NG-A9; CWE: 1104; route: n/a
- Source: dependency manifest
- Sink: `swig ^1.4.2` (package.json:22), rendering engine for every page

```text
unmaintained template engine on every request
```

Why: swig has had no release since 1.4.2; I treat it as an unmaintained component.

Fix: migrate to a maintained engine

### NG-A9-03 Deprecated bcrypt-nodejs

- Class: NG-A9; CWE: 1104; route: n/a
- Source: dependency manifest
- Sink: `bcrypt-nodejs 0.0.3` (package.json:8)

```text
deprecated pure-JS bcrypt
```

Why: The package is deprecated in favour of `bcrypt`/`bcryptjs`. It is imported (user-dao.js:1) but only used in commented code.

Fix: use `bcryptjs`

### NG-A9-04 Unmaintained node-esapi

- Class: NG-A9; CWE: 1104; route: n/a
- Source: dependency manifest
- Sink: `node-esapi 0.0.1` (package.json:20), used at profile.js:2,28

```text
abandoned 0.0.1 encoder
```

Why: A 0.0.1 package with no maintenance, used for security encoding.

Fix: use a maintained encoder

### NG-A9-05 End-of-life base image

- Class: NG-A9; CWE: 1104; route: n/a
- Source: container build
- Sink: `FROM node:12-alpine` (Dockerfile:1 and :7)

```text
end-of-life Node 12 runtime
```

Why: Node 12 no longer receives security fixes.

Fix: use a supported LTS image

## NG-A10: A10 Unvalidated Redirects

### NG-A10-01 Open redirect

- Class: NG-A10; CWE: 601; route: GET /learn
- Source: `req.query.url` (index.js:72)
- Sink: `res.redirect(req.query.url)` (index.js:72)

```text
/learn?url=https://evil --> 302 --> evil site
```

Why: No allow-list or relative-path check; a link on the trusted host sends the victim anywhere.

Fix: allow only relative paths or a host allow-list

## NG-REDOS: ReDoS

### NG-REDOS-01 ReDoS in bank routing check

- Class: NG-REDOS; CWE: 1333; route: POST /profile
- Source: `bankRouting` from `req.body` (profile.js:49)
- Sink: `/([0-9]+)+\#/.test(bankRouting)` (profile.js:59-61)

```text
long digit string without `#` --> nested quantifier --> exponential backtracking
```

Why: `([0-9]+)+` is a classic catastrophic pattern; about 30 digits with no trailing `#` block the event loop. body-parser's 100 kb default limit does not help.

Fix: `/^[0-9]+#$/`

### NG-REDOS-02 (EXTRA, TP) Polynomial regex in email check

- Class: NG-REDOS; CWE: 1333; route: POST /signup
- Source: `email` from `req.body` (session.js:192)
- Sink: `EMAIL_RE = /^[\S]+@[\S]+\.[\S]+$/` (session.js:143, used at 181)

```text
long run of `@` with no `.` --> overlapping `\S+` groups --> polynomial backtracking
```

Why: `\S` also matches `@` and `.`, so the three groups overlap. Growth is polynomial, not exponential; with a 100 kb body it is still a measurable stall. Requires the earlier checks to pass.

Fix: use a linear check, e.g. `/^[^@\s]+@[^@\s.]+\.[^@\s]+$/` plus a length cap

## NG-SSRF: SSRF

### NG-SSRF-01 SSRF in stock research

- Class: NG-SSRF; CWE: 918; route: GET /research
- Source: `req.query.url + req.query.symbol` (research.js:15)
- Sink: `needle.get(url, ...)` (research.js:16), response written back at :25

```text
?url=http://169.254.169.254/ --> server-side GET --> body returned to attacker
```

Why: Scheme, host and port are entirely attacker-chosen, so the server can be made to fetch internal addresses and return the content.

Fix: fixed base URL, allow-list host, validate `symbol` against `^[A-Z.]{1,6}$`
