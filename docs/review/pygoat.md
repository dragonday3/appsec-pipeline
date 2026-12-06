# PyGoat manual review

Commit `2aa4cc14f251e4a780e94e200aed6b36a5b15c21`, read in place, nothing modified. I read `introduction/views.py`, `urls.py`, `forms.py`, `pygoat/settings.py`, `challenge/views.py`, the lab pages under `introduction/templates/Lab/`, and every `dockerized_labs/*` app. I did not run any analyser. The line numbers below are ones I opened and checked. Machine-readable locations are in `DATA/ground-truth/pygoat-locations.yml`. This is a public training app, so I say "reproduced by reading" and claim no discovery.

## How the code is laid out

The Django app in `introduction/views.py` has no vulnerable logic of its own. Each lab view only does `render(request, "Lab/<X>/<x>.html")` behind a login check. The flawed code sits in separate Flask or Django apps under `dockerized_labs/`, which the lab page launches (`launchLab('<name>')`). So every flaw below lives in `dockerized_labs/` except the settings-level items in `pygoat/settings.py`. `challenge/views.py` sanitises usernames and image names before they reach Docker (`_sanitize_username`, `_sanitize_image_name`), and `traefik_auth_verify` compares the host against a full owner prefix; I traced both and found no injection there.

## Mapping from lab page to code

| Class | Lab page | Launches | Real code instance |
|---|---|---|---|
| PG-SQL | Lab/SQL/sql.html | sql_injection_lab | yes |
| PG-XSS | Lab/XSS/xss.html | xss_lab | yes (3 labs) |
| PG-CMD | Lab/CMD/cmd.html | command_injection_lab | yes (2 labs) |
| PG-XXE | Lab/XXE/xxe.html | xxe_lab | yes |
| PG-DESER | Lab/insec_des/insec_des.html | insec_des_lab | yes |
| PG-SSRF | Lab/ssrf/ssrf.html | ssrf_lab | yes (2 labs) |
| PG-SECMIS | Lab/sec_mis/sec_mis.html | sec_misconfig | yes (3 labs) plus main settings |
| PG-BAC | Lab/BrokenAccess/ba.html | broken_access_lab | yes |
| PG-BAUTH | Lab/BrokenAuth/bau.html | broken_auth_lab | partly: the OTP flow the page describes is not in this lab, it is in auth_failure_lab |
| PG-AUTH | Lab/AUTH/auth_home.html | broken_auth_lab | same lab as BAUTH |
| PG-DATAEXP | Lab/DataExp/data_exp.html | sensitive_data_exposure | yes |
| PG-A9 | Lab/A9/a9.html | a9_uckv_lab | yes |
| PG-A10 | Lab/A10/a10.html | insufficient_logging_lab | partly: the page's `/debug` log route and "logging page" do not exist in the code |
| PG-A11 | Lab/A11/a11.html | insecure_design_lab | yes (logic flaw) |

## Null-class proposals (class names and CWE sets from the lab itself; pygoat.yml untouched)

| Id | Proposed name | Proposed CWE set | Basis |
|---|---|---|---|
| PG-AUTH | Broken authentication, session and cookie handling | 565, 287, 614 | auth_home.html launches broken_auth_lab and its mitigation hint is "think about cookies and how they can expose secrets"; the lab's session is an unsigned base64 cookie |
| PG-DATAEXP | Sensitive data exposure / information disclosure | 200, 862, 312, 489 | data_exp.html describes DEBUG=True dumping settings; the lab app also exposes all users' card and SSN data |
| PG-A9 | Using components with known vulnerabilities | 1395, 502, 94 | a9.html: PyYAML 5.1 code execution and Pillow 8.0.0 ImageMath |
| PG-A10 | Insufficient logging and monitoring (with log injection) | 778, 117 | a10.html: unlogged successful logins, forged log lines |
| PG-A11 | Insecure design / business logic | 840, 799, 362 | a11.html: free-ticket cap that "logout and think" defeats |

These entries sit in the locations file with `cwe` set and a `note`. They are unscored under PREREG.

---

## PG-SQL

### PG-SQL-01 SQL injection, CWE-89
- Source: `dockerized_labs/sql_injection_lab/app.py:46` (`username`, also `:47` `password`)
- Sink: `dockerized_labs/sql_injection_lab/app.py:57` (`c.execute(sql_query)`), query built at `:50-52`
```
POST /lab form.username -> f-string (50-52) -> c.execute (57) -> row => "logged in"
                                                  \-> error text + query echoed (69)
```
Why exploitable: both fields are concatenated into the query with no parameter binding, so `admin'--` logs in as admin without the password. Errors and the query are rendered back, which helps a UNION attack.
Fix:
```python
c.execute("SELECT * FROM users WHERE username=? AND password=?", (username, password))
```
Also store a salted hash, not the stored md5-looking value.

## PG-XSS

### PG-XSS-01 Reflected XSS, CWE-79
- Source: `dockerized_labs/xss_lab/app.py:43` (`q`); render at `:55`
- Sink: `dockerized_labs/xss_lab/templates/lab1.html:30` (`{{ query|safe }}`)
```
GET /lab1?q=<payload> -> not in FAANG_DATA -> render_template(query=q) -> |safe -> HTML
```
Why exploitable: any `q` that is not a FAANG name is written into the page unescaped, so a crafted link runs script in the victim's browser.
Fix: delete `|safe` (autoescape does the rest), or `html.escape(q)`.

### PG-XSS-02 XSS behind a bypassable filter, CWE-79
- Source: `dockerized_labs/xss_lab/app.py:61` (`username`)
- Sink: `dockerized_labs/xss_lab/templates/lab2.html:24` (`{{ username|safe }}`)
```
POST username -> strip, replace("<script>","") (65) -> render -> |safe
```
Why exploitable: only the exact lowercase tags are removed, once. `<img src=x onerror=alert(1)>`, `<SCRIPT>`, or `<scr<script>ipt>` all pass.
Fix: remove `|safe`; never filter by blocklist.

### PG-XSS-03 XSS in script context, CWE-79
- Source: `dockerized_labs/xss_lab/app.py:73` (`username`); `re.sub(r"\w", "", ...)` at `:76-77`, render `:78`
- Sink: `dockerized_labs/xss_lab/templates/lab3.html:28` (`{{ code }}` inside `<script>`)
```
POST username -> delete [A-Za-z0-9_] -> {{ code }} inside <script> -> JS executes
```
Why exploitable: autoescape does not help in a JS context. The input is already stripped of letters and digits, but `[]()!+` survive, so a JSFuck-style payload runs `alert(1)`.
Fix: do not place user data in script blocks; pass it through `|tojson` into a data attribute and read it with `JSON.parse`.

## PG-CMD

### PG-CMD-01 OS command injection, CWE-78
- Source: `dockerized_labs/command_injection_lab/app.py:19` (`domain`), `:20` (`os`)
- Sink: `dockerized_labs/command_injection_lab/app.py:29-31` (`subprocess.Popen(command, shell=True)`), command built `:22-25`
```
POST domain -> f"dig {domain}" -> Popen(shell=True) -> output rendered
```
Why exploitable: `example.com; id` runs a second command in the shell and the output comes back in the page.
Fix:
```python
if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", domain): abort(400)
subprocess.run(["dig", domain], capture_output=True, text=True, timeout=5)
```

### PG-CMD-02 Code injection through eval, CWE-95
- Source: `dockerized_labs/command_injection_lab/app.py:48`
- Sink: `dockerized_labs/command_injection_lab/app.py:49` (`eval(expression)`)
```
POST val -> eval() -> str(output) rendered
```
Why exploitable: `__import__('os').popen('id').read()` executes directly. Note CWE-95 is not in PG-CMD's class set [78]; I record the true CWE and flag the mismatch.
Fix: `ast.literal_eval`, or a small arithmetic parser over `ast` nodes.

## PG-XXE

### PG-XXE-01 XML external entity, CWE-611
- Source: `dockerized_labs/xxe_lab/app.py:61` (`request.data`)
- Sink: `dockerized_labs/xxe_lab/app.py:61` (`parseString(..., parser=parser)`), parser set up at `:57-58`
```
POST /parse text/xml -> make_parser + feature_external_ges=True -> entity resolved -> text stored -> /see
```
Why exploitable: external general entities are switched on explicitly, so `<!ENTITY x SYSTEM "file:///etc/passwd">` is read and the value is stored and shown at `/see` (output is `<pre>{{ com }}</pre>`).
Fix: leave `feature_external_ges` False (set `feature_external_pes` False too) or parse with `defusedxml`, which the root `requirements.txt` already lists.

## PG-DESER

### PG-DESER-01 Insecure deserialization, CWE-502
- Source: `dockerized_labs/insec_des_lab/main.py:37` (form `serialized_data`)
- Sink: `dockerized_labs/insec_des_lab/main.py:40` (`pickle.loads`)
```
POST /deserialize -> b64decode (38) -> pickle.loads (40) -> isinstance check (42, too late)
```
Why exploitable: a pickle whose `__reduce__` returns `(os.system, ("cmd",))` executes during `loads`; the `isinstance` test runs after the damage. The `User.__reduce__` at `:14` is also forgeable to set `is_admin=True`.
Fix: use JSON plus an HMAC over the payload, never pickle for data from the client.

## PG-SSRF

### PG-SSRF-01 Server-side request forgery, CWE-918
- Source: `dockerized_labs/ssrf_lab/app.py:35` (`url`)
- Sink: `dockerized_labs/ssrf_lab/app.py:37` (`requests.get(url)`)
```
POST /lab2 url -> requests.get (no allow-list) -> response.text -> lab2.html |safe
```
Why exploitable: the server fetches any URL, including `http://127.0.0.1:5000/internal` and cloud metadata addresses, and returns the body. See also PG-EXTRA-03 and PG-EXTRA-04 on the same lab.
Fix: allow-list scheme and host, resolve the name and reject private, loopback and link-local addresses, set `allow_redirects=False` and a timeout.

### PG-SSRF-02 Blog file read, path traversal (lab 1), CWE-22
- Source: `dockerized_labs/ssrf_lab/app.py:18` (`blog`)
- Sink: `dockerized_labs/ssrf_lab/app.py:22` (`open(file_path)`), joined at `:21`
```
POST /lab1 blog=../app.py -> os.path.join(dirname, file) -> open -> content rendered
```
Why exploitable: `../` or an absolute path escapes the `blogs` folder, so any file the process can read is returned. It sits on the SSRF lab page, but its CWE (22) is outside PG-SSRF's set [918]; I record it as it is.
Fix: `send_from_directory("blogs", name)` after `secure_filename`, or check the resolved path with `Path.resolve().is_relative_to(blogs_dir)`.

Note: ssrf.html tells the reader to browse `/ssrf_target`. No such route exists in the code; the internal endpoint is `/internal` in the lab app.

## PG-SECMIS

### PG-SECMIS-01 Trusting a client header (lab 1), CWE-16 (290/807 in substance)
- Source/Sink: `dockerized_labs/sec_misconfig/app.py:30`
```
GET /lab1/get-secret  X-Host: admin.localhost:8000 -> equality check -> secret_key JSON
```
Why exploitable: the "who is admin" decision is a request header the client sets freely.
Fix: authenticate the caller and authorise on server-side identity; never decide on a header.

### PG-SECMIS-02 Debug mode and config in error handler (lab 2), CWE-16 (489/215)
- Source: any request to an unknown route; sink `dockerized_labs/sec_misconfig/app.py:135` (`app.run(debug=True)`), `app.debug = True` at `:8`
- The 404 handler at `:50-83` builds credentials and raises at `:80`, so the Werkzeug debugger page shows frame locals.
```
GET /nope -> 404 handler -> raise Exception -> debugger page with app_config locals
```
Why exploitable: with debug on, an unauthenticated user reads the secrets held in the handler's locals.
Fix: `debug=False`, an error handler that returns a fixed message, and no secrets in local variables.

### PG-SECMIS-03 Weak JWT secret and client-chosen role (lab 3), CWE-16 (798/269)
- Source: `dockerized_labs/sec_misconfig/app.py:98` (secret literal), role read from JSON at `:95`
- Sink: `dockerized_labs/sec_misconfig/app.py:100` (`jwt.encode`); verification at `:117`
```
POST /lab3/get-token {role:"admin"} -> jwt.encode(secret123) -> /verify-token role==admin
```
Why exploitable: the issuer signs whatever role the caller asks for, and the key `secret123` is hard-coded and guessable, so tokens can be forged either way.
Fix: derive the role from the server-side user record and load a long random key from the environment.

### PG-SECMIS-04 Main app settings, CWE-16 (489)
- Location: `pygoat/settings.py:28` (`DEBUG = True`); the flag the lab hunts is `SENSITIVE_DATA` at `:25`
```
any unhandled exception -> Django debug page -> settings listing (SECRET_KEY masked, SENSITIVE_DATA name lacks a masked keyword)
```
Why exploitable: the debug page prints non-masked settings, so `SENSITIVE_DATA` is shown. The name does not contain KEY, PASS, SECRET, SIGNATURE, TOKEN or API, so Django does not hide it.
Fix: `DEBUG = os.environ.get("DEBUG") == "1"` and rename or drop the flag. Related items are PG-EXTRA-17 (hard-coded `SECRET_KEY`) and the missing `SESSION_COOKIE_SECURE` and `CSRF_COOKIE_SECURE` settings (no entry; I only note them).

## PG-BAC

### PG-BAC-01 Client-controlled privilege cookie, CWE-639
- Source/Sink: `dockerized_labs/broken_access_lab/main.py:35` (`request.cookies.get("admin") == "1"`); cookie issued at `:60`
```
login as jack -> Set-Cookie admin=0 -> client edits admin=1 -> GET /lab/login -> admin page + key
```
Why exploitable: the cookie is plain, unsigned, and trusted on the next request before any credential check.
Fix: keep the role in a signed server-side session and read it from there. Separate defect: when the request is a GET with no cookie, `username` is unbound at `:46` and raises, which `debug=True` turns into a traceback.

No other real code instance exists for this lab. `a1_broken_access` in `introduction/views.py:259` is a theory page only.

## PG-BAUTH

### PG-BAUTH-01 OTP without attempt limit, CWE-287 (307/330)
- Source: `dockerized_labs/auth_failure_lab/app.py:120` (`otp`)
- Sink: `dockerized_labs/auth_failure_lab/app.py:123` (`otp == stored_admin_otp`); OTP created at `:99` (`random.randint(100, 999)`)
```
POST /lab1 (admin email in the form) -> 3-digit OTP stored (102) -> POST /lab1/verify otp=100..999 -> match
```
Why exploitable: 900 possible values, no counter or lockout, so a loop finds it in seconds. `bau.html` describes exactly this flow but the lab it launches (`broken_auth_lab`) has no OTP code. I record the instance where the code is.
Fix: `secrets.randbelow` for 6 digits, per-account attempt limit with lockout, expiry, and a constant-time compare.

### PG-BAUTH-02 Weak default and plaintext passwords, CWE-521
- Source: `dockerized_labs/broken_auth_lab/app.py:48`; sink `:53`
- Defaults at `:21` and `:26` (`admin123`, `password123`); plaintext store at `:84`; no policy at `:80`
```
POST /login password -> == users[u]["password"] (plaintext) 
POST /register password -> stored as typed
```
Why exploitable: guessable well-known passwords on the admin account, and a database leak gives every password at once.
Fix: `werkzeug.security.generate_password_hash` / `check_password_hash`, length and breach checks, no seeded default accounts.

### PG-BAUTH-03 Predictable reset token returned to caller, CWE-287 (640/330)
- Source: `dockerized_labs/broken_auth_lab/app.py:97` (`email`); sink `:103`
```
POST /reset-password email -> md5(email:now) (103) -> flash("...reset/<token>") (108) -> /reset/<token>
```
Why exploitable: the token is derived from guessable inputs and is placed in the response, so whoever knows an address can start a reset without owning the mailbox.
Fix: `secrets.token_urlsafe(32)`, store only its hash with an expiry, send it by mail and never echo it.

## PG-AUTH (proposal: broken authentication, cookie/session handling)

### PG-AUTH-01 Forgeable session cookie, CWE-565
- Source: `dockerized_labs/broken_auth_lab/app.py:124`; sink `:130` (`b64decode(session_token).decode().split(":")[0]`)
```
login -> cookie = base64("user:timestamp") (58-60) -> any client sends base64("admin:x") -> /dashboard as admin
```
Why exploitable: the cookie holds the identity and nothing signs it, so a user edits it to `admin`.
Fix: Flask `session` (signed) with a random key, or a server-side session id from `secrets.token_urlsafe`.

### PG-AUTH-02 Session cookie flags, CWE-614 (1004)
- Location: `dockerized_labs/broken_auth_lab/app.py:66` (also `:64`, a 30-day cookie)
Why: no `Secure` or `HttpOnly`, so script and plain HTTP can read the cookie.
Fix: `set_cookie("session", v, secure=True, httponly=True, samesite="Lax")`.

## PG-DATAEXP (proposal: sensitive data exposure / information disclosure)

### PG-DATAEXP-01 Debug mode on, CWE-489
- `dockerized_labs/sensitive_data_exposure/sensitive_data_lab/settings.py:11` (`DEBUG = True`), `:13` (`ALLOWED_HOSTS = ["*"]`), `:8` hard-coded `SECRET_KEY`.
- Fix: `DEBUG` from environment, explicit hosts. The page also names the Django rule that settings with API/KEY/PASS/SECRET/SIGNATURE/TOKEN in the name are masked.

### PG-DATAEXP-02 Unauthenticated dump of all users, CWE-862
- Source: `dockerized_labs/sensitive_data_exposure/dataexposure/views.py:128`; sink `:150` (`JsonResponse`), loop `:136-144`
```
GET /api/all-users/ (no login) -> UserData.objects.all() -> username, card, SSN, api_key
```
Why exploitable: no decorator and no check, so anyone gets every record.
Fix: `@login_required` plus `is_staff` check, and drop card, SSN and key from the payload.

### PG-DATAEXP-03 Plaintext card number and SSN at rest, CWE-312
- `dataexposure/models.py:7-8`; written at `views.py:63-65`. Fix: do not store card data; encrypt or tokenise the rest.

### PG-DATAEXP-04 Non-cryptographic API key, CWE-338
- `dataexposure/views.py:50` (`random.choices`), used at `:67`. Fix: `secrets.token_urlsafe(32)`.

### PG-DATAEXP-05 Full card and SSN returned to the owner, CWE-359
- `dataexposure/views.py:102-124` returns unmasked values at `/api/user-data/`. Fix: mask to the last four digits and omit the SSN.

## PG-A9 (proposal: components with known vulnerabilities)

### PG-A9-01 PyYAML unsafe load, CWE-502
- Source: `dockerized_labs/a9_uckv_lab/app.py:50` (`request.files`); sink `:62` (`yaml.load(file.stream, Loader=yaml.Loader)`)
```
POST /upload_yaml file -> yaml.load (full Loader) -> !!python/object/apply:subprocess.Popen runs
```
Fix: `yaml.safe_load`, and upgrade PyYAML.

### PG-A9-02 Pillow ImageMath.eval, CWE-94
- Source: `app.py:80` (`expression`); sink `:94` (`ImageMath.eval(expression, ...)`)
```
POST /process_image expression -> ImageMath.eval -> Python eval inside Pillow 8.0.0
```
Why exploitable: Pillow before 9.0.0 evaluates the expression with `eval`, so the expression can reach builtins. Fix: do not accept an expression from the client; upgrade Pillow.

### PG-A9-03 / 04 / 05 Vulnerable pins, CWE-1395
- `dockerized_labs/a9_uckv_lab/requirements.txt:2` (`pyyaml==5.1`), `:3` (`pillow==8.0.0`), and root `requirements.txt:24` (`PyYAML==5.1`).
- The root file also pins older `sqlparse==0.3.1` (`:27`), `urllib3==1.26.9` (`:28`) and `Werkzeug==2.1.2` (`:29`); I did not check CVE status for these and enter nothing for them.

## PG-A10 (proposal: insufficient logging and monitoring, with log injection)

### PG-A10-01 Successful login not logged, CWE-778
- Source: `dockerized_labs/insufficient_logging_lab/app.py:37`; sink `:40-42`
```
POST /lab1/login ok -> redirect, no log line (41-42)
POST /lab1/login fail -> one line to app.log, no counter, no alert (45)
```
Fix: log success and failure with user, source address and outcome, count failures, alert on a threshold.

### PG-A10-02 Log injection, CWE-117
- Source: `app.py:36` (`username`); sink `:45` (`log_to_file(f"Login failed for username: {username}")`, writer at `:18-21`)
```
username="x\n2025-01-01 - Login ok for admin" -> appended verbatim -> forged entry
```
Fix: reject or escape CR/LF before writing, use structured logging.

Not found in code: the `/debug` log route that a10.html describes and the "logging page" of lab 2. There is no view of the log in the app, so those parts of the lab have no code instance. PG-EXTRA-12 and PG-EXTRA-13 (unauthenticated password and role change) are real flaws in this lab.

## PG-A11 (proposal: insecure design / business logic)

### PG-A11-01 Ticket cap enforced per account, CWE-840 (799/362)
- Source: `dockerized_labs/insecure_design_lab/app.py:104` (`count`); sink `:107` (`if user_ticket_count + count <= 5`), insert `:108-111`
```
register user A: claim 5 -> register user B: claim 5 ... until 60 sold (124) -> /lab ticket claim passes
```
Why exploitable: the limit is keyed to the account and accounts cost nothing; the count-then-insert is also not atomic, so parallel posts can exceed it. The lab hint "logout and think" points to new accounts.
Fix: bind the limit to a verified identity (email or payment), do the count and insert in one locked transaction, and rate-limit registration.

---

## Extras (not on the class list)

Criterion: attacker-controlled input reaches the sink with no effective sanitisation, shown by trace. Debug-mode and hard-coded-secret items are settings-level; I list them as EXTRA with a short reason. I do not enter each placeholder `SECRET_KEY` string in the lab apps one by one (`your-secret-key-here` and similar); any finding on one of those I will triage as TP (CWE-798) on the same reasoning as PG-EXTRA-16.

| Id | Verdict | CWE | Location | Trace or reason |
|---|---|---|---|---|
| PG-EXTRA-01 | TP | 502 | software_integrity_lab/app.py:44 | cookie `token` (33) -> b64decode (43) -> `pickle.loads`; no signature |
| PG-EXTRA-02 | TP | 1336 | template_injection_lab/app.py:111 | form `title`, `content` (95-96) -> f-string into a Jinja file (43-44) -> `render_template` (111) evaluates `{{ ... }}`. The comment at 98 claims it was patched, but the same file still writes raw input into the template |
| PG-EXTRA-03 | TP | 79 | ssrf_lab/templates/lab2.html:26 | fetched body (app.py:37-39) rendered `\|safe`; an attacker-hosted page runs script |
| PG-EXTRA-04 | TP | 348 | ssrf_lab/app.py:56 | `get_client_ip` (45-49) trusts X-Forwarded-For; the localhost check is bypassed with one header |
| PG-EXTRA-05 | TP | 565 | auth_failure_lab/app.py:188 | cookie `session_id` base64 JSON, unsigned (184-197); username and role forgeable |
| PG-EXTRA-06 | TP | 204 | auth_failure_lab/app.py:140 | different message for unknown user (140) vs wrong password (171) |
| PG-EXTRA-07 | TP | 916 | auth_failure_lab/app.py:213 | unsalted SHA-256 of the submitted password against a table (48-73) |
| PG-EXTRA-08 | TP | 328 | crypto_failure_lab/app.py:38 | MD5 password hash |
| PG-EXTRA-09 | TP | 328 | crypto_failure_lab/app.py:25 | SHA-1 in `custom_hash` |
| PG-EXTRA-10 | TP | 565 | crypto_failure_lab/app.py:71 | cookie `user\|expiry` base64, `username == "admin"` grants admin |
| PG-EXTRA-11 | TP | 798 | crypto_failure_lab/app.py:88 | literal credential in the login check |
| PG-EXTRA-12 | TP | 306 | insufficient_logging_lab/app.py:61 | `change_password` has no auth; any POST sets any password |
| PG-EXTRA-13 | TP | 306 | insufficient_logging_lab/app.py:74 | `change_role` has no auth; any POST makes any user admin |
| PG-EXTRA-14 | TP | 209 | sde/app.py:42 | 404 handler builds a dump of `app.config` and raises; debug page shows keys and `FLAG` |
| PG-EXTRA-15 | TP | 256 | insecure_design_lab/app.py:76 | password stored and compared in plaintext (56) |
| PG-EXTRA-16 | TP | 798 | broken_auth_lab/app.py:16 | hard-coded Flask key that signs the `flash()` session cookie |
| PG-EXTRA-17 | TP | 798 | pygoat/settings.py:23 | hard-coded Django `SECRET_KEY` (also `SECRET_COOKIE_KEY` at 179) |
| PG-EXTRA-18 to 32 | TP | 489 | `app.run(host="0.0.0.0", debug=True)` in 15 lab apps | listed one per file in the locations file: sql 78, cmd 60, xxe 95, broken_access 70, broken_auth 147, a9 124, insufficient_logging 96, insecure_design 153, auth_failure 238, template_injection 123, software_integrity 90, sde 49, dependency_attack 198, open_source_library_attack 259, package_injection 260. The debugger and tracebacks are reachable from the network |
| PG-EXTRA-33 | FP | 79 | software_integrity_lab/templates/lab2.html:43 | `username` (app.py:60) sits inside a JS string; autoescape turns quote, angle bracket and ampersand into entities, so it cannot end the string or script block. I could not break out of it by reading the template and filter |
| PG-EXTRA-34 | FP | 601 | xss_lab/app.py:84 | redirect to `request.referrer`; the browser sets it to the page the visitor came from, so there is no destination of the attacker's choosing |
| PG-EXTRA-35 | FP | 338 | insecure_design_lab/app.py:33 | `random.choices` ticket code is only compared with the caller's own rows (129-130); not a secret |
| PG-EXTRA-36/37/38 | FP | 352 | introduction/views.py:155, 258, 269 | `@csrf_exempt` on views that only render a theory page; no state change |
| PG-EXTRA-39 | FP | 79 | challenge/templates/challenge.html:51 | `\|safe` on the server-issued CSRF token, an alphanumeric value not taken from a request |
| PG-EXTRA-40 | FP | 338 | introduction/views.py:240 | `gentckt()` is defined and never called |

Items I looked at and did not enter: the Docker socket mount in `docker-compose.yml` (lines 14, 29) and `challenge/views.py` container handling (no attacker input reaches them; both sanitise names); the A03:2025 supply-chain labs (`dependency_attack_lab`, `package_injection_lab`, `open_source_library_attack_lab`), which simulate a malicious package with fixed data and have no attacker-controlled sink beyond `debug=True`; and `traefik_auth_verify`, where the host check and prefix match hold up on reading.

## Counts

Documented flaws per class: SQL 1, XSS 3, CMD 2, XXE 1, DESER 1, SSRF 2, SECMIS 4, BAC 1, BAUTH 3 (scored classes: 18). Null classes, proposals only: AUTH 2, DataExp 5, A9 5, A10 2, A11 1 (15). Extras: 40, of which 32 TP and 8 FP.
