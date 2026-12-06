# WebGoat lesson subset: manual code review

Target: WebGoat at commit `552b81b6ca2ef4473493dd82f4be6d48885b0a32`, read-only checkout in `targets/webgoat`.
Scope: the 8 lessons in `DATA/ground-truth/webgoat-subset.yml` (sqlinjection, xss, xxe, pathtraversal, deserialization, jwt, idor, ssrf).
Method: I read every Java file in those lesson directories in full and traced each `@RequestParam`, `@RequestBody`, `@PathVariable` and `@CookieValue` to its use. I reproduced the flaws by reading the code; I did not run the app. No scanner output is used here. WebGoat is a public training application, so these are reproductions of known, intentional weaknesses, not new findings.

`L` below stands for `src/main/java/org/owasp/webgoat/lessons/`. Line numbers were checked against the files at this commit. Machine-readable locations are in `DATA/ground-truth/webgoat-locations.yml`.

Counting rule: I record one flaw per distinct sink line. Where several routes reach the same sink line (XXE, the upload sink in path traversal, the 6a sink in SQLi) I list them as variants of one flaw, because the pairing rule in `PREREG.md` matches a flaw to at most one finding.

## Summary

| Class | Documented flaws | Notes |
|---|---|---|
| WG-SQLI | 12 | 11 string-built queries plus one `ORDER BY` concatenated into a prepared statement |
| WG-XSS | 2 | reflected (5a, linkable GET) and stored comments (visible to the author only) |
| WG-XXE | 1 | one parser, three routes |
| WG-PATH | 3 | upload filename, zip slip, random-picture `id` |
| WG-DESER | 1 | `ObjectInputStream.readObject` on a request parameter |
| WG-JWT | 8 | weak/hard-coded keys, unsigned tokens accepted, `kid` and `jku` trust, unbound refresh token |
| WG-IDOR | 2 | view and edit another profile by id |
| WG-SSRF | 0 | no real server-side instance (see class section) |

Extras: 9 (2 TP, 7 FP). Lessons with no server-side instance of their class: ssrf. Parts of jwt (`JWTDecodeEndpoint`, `JWTQuiz`), xss (lessons 1, 6a, quiz, DOM verifiers, mitigation 3 and 4) and idor (`IDORDiffAttributes`, `IDORViewOwnProfile`, `IDORViewOwnProfileAltUrl`, `IDORLogin`) only compare strings or serve the caller's own record, so they carry no flaw.

---

## WG-SQLI (CWE-89)

All 11 introduction/advanced endpoints take a request parameter, concatenate it into SQL text and run it on a `java.sql.Statement` (or a prepared statement whose text is already tainted). Nothing escapes or parameterises the value. The shared fix is the same: bind values with `?` and `setString`/`setInt`.

Generic fix sketch (applies to 01-11):

```java
var ps = connection.prepareStatement("SELECT * FROM employees WHERE last_name = ? AND auth_tan = ?");
ps.setString(1, name); ps.setString(2, authTan);
```

### WG-SQLI-01 (lesson 2, `POST /SqlInjection/attack2`)
- CWE-89. Source `L sqlinjection/introduction/SqlInjectionLesson2.java:42` (`@RequestParam String query`). Sink `:49` (`statement.executeQuery(query)`).
- Flow: `query param -> completed():43 -> injectableQuery():46 -> Statement.executeQuery:49`
- Why: the whole SQL statement is the request parameter; the caller chooses the query. Any read on the lesson database is possible.
- Fix: the endpoint exists to teach, so the fix is to not accept SQL at all; accept a department name and bind it.

### WG-SQLI-02 (lesson 3, `POST /SqlInjection/attack3`)
- CWE-89. Source `SqlInjectionLesson3.java:37`. Sink `:47` (`statement.executeUpdate(query)`).
- Flow: `query param -> injectableQuery():41 -> executeUpdate:47`
- Why: raw request text is run as an update, so INSERT/UPDATE/DELETE and DDL are all reachable.
- Fix: as above; never execute caller-supplied DML.

### WG-SQLI-03 (lesson 4, `POST /SqlInjection/attack4`)
- CWE-89. Source `SqlInjectionLesson4.java:38`. Sink `:46` (`executeUpdate(query)`, then `connection.commit()` at `:47`).
- Flow: `query param -> injectableQuery():42 -> executeUpdate:46 -> commit`
- Why: same as 02, and the change is committed, so schema changes persist.
- Fix: as above.

### WG-SQLI-04 (lesson 5, `POST /SqlInjection/attack5`)
- CWE-89. Source `SqlInjectionLesson5.java:55` (parameter bound by name, no annotation). Sink `:65` (`statement.executeQuery(query)`).
- Flow: `query -> completed():57 -> injectableQuery():60 -> executeQuery:65`
- Why: arbitrary statements including `GRANT` run on the lesson connection.
- Fix: as above.

### WG-SQLI-05 (lesson 5a, `POST /SqlInjection/assignment5a`)
- CWE-89. Source `SqlInjectionLesson5a.java:40` (`account`, `operator`, `injection`). Sink `:52`; the string is built at `:47-48`.
- Flow: `account+" "+operator+" "+injection (:41) -> "... last_name = '" + x + "'" (:48) -> executeQuery:52`
- Why: three fields are joined and placed inside a quoted literal; a closing quote plus `OR '1'='1` returns every row.
- Fix: bind `account` as a parameter and drop `operator`/`injection`.

### WG-SQLI-06 (lesson 5b, `POST /SqlInjection/assignment5b`)
- CWE-89. Source `SqlInjectionLesson5b.java:39` (`userid`). Sink `:48` (`prepareStatement(queryString, ...)`); the text is built at `:45`.
- Flow: `userid -> "... userid= " + accountName (:45) -> prepareStatement:48 -> executeQuery:69`
- Why: `login_count` is bound with `setInt`, but `userid` is concatenated into the statement text before it is prepared, so preparing it protects nothing. A numeric context needs no quote to break out of.
- Fix: `"... WHERE Login_Count = ? AND userid = ?"` with `setInt(1,..)` and `setString(2, userid)`.

### WG-SQLI-07 (lesson 8, `POST /SqlInjection/attack8`)
- CWE-89. Source `SqlInjectionLesson8.java:43` (`name`, `auth_tan`). Sink `:62` (`executeQuery(query)`); built at `:49-54`.
- Flow: `name, auth_tan -> concatenated into employees query (:49-54) -> executeQuery:62 -> generateTable (:66)`
- Why: both fields sit inside string literals; injected rows are rendered back, so data is read out.
- Fix: generic sketch above.

### WG-SQLI-08 (lesson 9, `POST /SqlInjection/attack9`)
- CWE-89. Source `SqlInjectionLesson9.java:44`. Sink `:65` (`statement.execute(queryInjection)`); built at `:50-55`.
- Flow: `name, auth_tan -> queryInjection (:50-55) -> execute:65`
- Why: `execute` accepts stacked statements on H2, so an UPDATE of the salary table is possible; the change is committed at `:72`.
- Fix: generic sketch.

### WG-SQLI-09 (lesson 10, `POST /SqlInjection/attack10`)
- CWE-89. Source `SqlInjectionLesson10.java:43` (`action_string`). Sink `:56`; built at `:49` inside a `LIKE '%...%'` literal.
- Flow: `action_string -> LIKE '%"+action+"%' (:49) -> executeQuery:56`
- Why: a stacked `DROP TABLE access_log` is the lesson goal; nothing blocks it.
- Fix: `LIKE ?` with `setString(1, "%" + action + "%")`.

### WG-SQLI-10 (advanced challenge register, `PUT /SqlInjectionAdvanced/register`)
- CWE-89. Source `L sqlinjection/advanced/SqlInjectionChallenge.java:50` (`username_reg`). Sink `:61` (`statement.executeQuery(checkUserQuery)`); built at `:58-59`.
- Flow: `username_reg -> "select userid ... = '"+username+"'" (:59) -> executeQuery:61 -> existence check`
- Why: the existence check is injectable and gives a boolean oracle, so a blind injection recovers Tom's password. The length check at `:87` allows 250 characters, enough for a payload. The INSERT at `:66-71` is parameterised and the login endpoint (`SqlInjectionChallengeLogin.java:33-37`) is safe; only this check is flawed.
- Fix: use a prepared `select userid from sql_challenge_users where userid = ?`.

### WG-SQLI-11 (advanced 6a, `POST /SqlInjectionAdvanced/attack6a`)
- CWE-89. Source `SqlInjectionLesson6a.java:44` (`userid_6a`). Sink `:72`; built at `:54`.
- Flow: `userid_6a -> "... last_name = '"+accountName+"'" (:54) -> executeSqlInjection:68 -> executeQuery:72`
- Why: UNION injection reads `user_system_data`. The only check (`unionQueryChecker`, `:65`) merely changes the message.
- Variants reaching the same sink: `L sqlinjection/mitigation/SqlOnlyInputValidation.java:31` (rejects a space, `:32`) and `SqlOnlyInputValidationOnKeywords.java:36` (strips `FROM`/`SELECT` once, `:37`). Both forward to `lesson6a.injectableQuery()`. The space check is bypassed with `/**/` and the keyword strip with `SELSELECTECT`/`FRFROMOM`, so they do not stop the flaw.
- Fix: parameterise at `:54`.

### WG-SQLI-12 (mitigation servers, `GET /SqlInjectionMitigations/servers`)
- CWE-89. Source `L sqlinjection/mitigation/Servers.java:45` (`column`). Sink `:50` (`prepareStatement(... + column)`).
- Flow: `column -> "... order by " + column (:52-53) -> prepareStatement:50 -> executeQuery:54`
- Why: placeholders cannot be used for identifiers, so the prepared statement does not help; `column` can hold a sub-select that leaks data through ordering.
- Fix: allow-list the column.

```java
private static final Set<String> COLS = Set.of("id","hostname","ip","mac","status","description");
if (!COLS.contains(column)) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
```

Safe code I checked and did not count: `SqlInjectionLesson13.java:45-48` (parameterised), `SqlInjectionLesson6b.java:44` (constant query), `SqlInjectionChallengeLogin.java:34-37` (parameterised), `SqlInjectionLesson10a`/`10b`/`Quiz` (pattern checks on submitted text; 10b only compiles it, never runs it).

---

## WG-XSS (CWE-79)

WebGoat renders `AttackResult.output` and feedback with jQuery `.html()` (`src/main/resources/webgoat/static/js/goatApp/views/forms.js:128`, comment at `:15`), and CSRF protection is off (`container/WebSecurityConfig.java:75`). Server-side Java never encodes before putting text in the response.

### WG-XSS-01 (reflected, `GET /CrossSiteScripting/attack5a`)
- CWE-79. Source `L xss/CrossSiteScriptingLesson5a.java:49` (`field1`). Sink `:65` (cart HTML built), returned via `.output(cart.toString())` at `:79`, `:84`, `:89`.
- Flow: `field1 (query string) -> cart.append("...card:" + field1) (:65) -> AttackResult.output -> .html() in browser`
- Why: `field1` is placed in HTML without encoding on all three return paths. A link with `field1=<script>alert(1)</script>` runs script in the visitor's session. `XSS_PATTERN` (`:31-34`) only decides success and does not sanitise. GET makes it linkable.
- Fix: encode before building the fragment, e.g. `org.springframework.web.util.HtmlUtils.htmlEscape(field1)` at `:65`, and render the output with `.text()` client-side.

### WG-XSS-02 (stored, `POST /CrossSiteScriptingStored/stored-xss`)
- CWE-79. Source `L xss/stored/StoredXssComments.java:76` (`@RequestBody String commentStr`, parsed at `:77`). Sink `:70` (stored comments returned unencoded; stored at `:83`).
- Flow: `JSON body.text -> parseJson:93 -> userComments (:83-84) -> retrieveComments():70 -> .html()`
- Why: comment text is saved and later returned verbatim, so a `<script>` comment executes whenever the comments are loaded. The seeded comment at `:47` shows the intent. Caveat I verified in the code: `retrieveComments` merges the shared seeded list with only the caller's own comments (`:64-68`), so in this implementation the payload reaches the author's session only.
- Fix: escape on output (`HtmlUtils.htmlEscape(comment.getText())` before storing or returning) and render with `.text()`.

Reviewed with no server-side XSS: `CrossSiteScriptingLesson1`, `6a` (regex check on a route string), `Quiz`, `DOMCrossSiteScripting`, `DOMCrossSiteScriptingVerifier`, `mitigation/CrossSiteScriptingLesson3` and `4` (pattern checks on submitted code). The DOM lessons' flaws are client-side JavaScript, so they are out of scope.

---

## WG-XXE (CWE-611)

### WG-XXE-01 (`POST /xxe/simple`, variants `/xxe/content-type`, `/xxe/blind`)
- CWE-611. Source `L xxe/SimpleXXE.java:51` (`@RequestBody String commentStr`). Sink `L xxe/CommentsCache.java:86` (`xif.createXMLStreamReader(new StringReader(xml))`), unmarshalled at `:89`.
- Flow: `XML body -> SimpleXXE:54 comments.parseXml(xml,false) -> XMLInputFactory (:78) -> createXMLStreamReader:86 -> JAXB unmarshal:89`
- Why: `parseXml` only sets `ACCESS_EXTERNAL_DTD`/`ACCESS_EXTERNAL_SCHEMA` when `securityEnabled` is true (`:81-84`), and every caller passes `false`. Default `XMLInputFactory` resolves external entities, so `<!ENTITY x SYSTEM "file:///...">` reads local files into the comment text, which `checkSolution` reads back at `:56`.
- Variants through the same sink: `ContentTypeAssignment.java:48,60` (XML parsed when the `Content-Type` header contains `application/xml`) and `BlindSendFileAssignment.java:70,79` (blind/out-of-band, the text is masked only if it contains the secret, `:80-82`).
- Fix: harden the factory unconditionally.

```java
xif.setProperty(XMLInputFactory.SUPPORT_DTD, false);
xif.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
```

`Ping.java` has no controller or mapping annotation on the class, so it is not routed; I did not count it. `User.java`, `Comment.java` and `CommentsEndpoint.java` hold no parsing.

---

## WG-PATH (CWE-22)

### WG-PATH-01 (profile upload, `POST /PathTraversal/profile-upload`)
- CWE-22. Source `L pathtraversal/ProfileUpload.java:41` (`fullName`). Sink `L pathtraversal/ProfileUploadBase.java:51` (`new File(uploadDirectory, fullName)`), written at `:52-53`.
- Flow: `fullName -> execute():40 -> new File(dir, fullName):51 -> createNewFile/FileCopyUtils.copy:52-53`
- Why: `fullName` is used as a path component with no normalisation, so `../../x` writes outside the user's directory. The canonical-path comparison at `:78-83` only detects the attempt for scoring and does not block it.
- Variants through the same sink: `ProfileUploadFix.java:43` strips `../` once (`fullName.replace("../","")`), so `....//` collapses to `../`; `ProfileUploadRemoveUserInput.java:41` passes `file.getOriginalFilename()`, which is client-controlled and may contain separators.
- Fix: resolve and verify containment, and use a generated name.

```java
Path base = uploadDirectory.toPath().toRealPath();
Path target = base.resolve(Path.of(fullName).getFileName()).normalize();
if (!target.startsWith(base)) throw new IllegalArgumentException("bad name");
```

### WG-PATH-02 (zip slip, `POST /PathTraversal/zip-slip`)
- CWE-22. Source `L pathtraversal/ProfileZipSlip.java:57` (`uploadedFileZipSlip`; entry names read at `:78`). Sink `:81` (`Files.copy(is, f.toPath(), REPLACE_EXISTING)`), target built at `:79`.
- Flow: `zip upload -> ZipEntry.getName():79 -> new File(tmpDir, name) -> Files.copy:81`
- Why: entry names such as `../../../x.jpg` are not checked, so extraction escapes the temp directory and overwrites files.
- Fix: `Path out = tmp.resolve(e.getName()).normalize(); if (!out.startsWith(tmp)) throw ...;` before the copy.

### WG-PATH-03 (random picture, `GET /PathTraversal/random-picture`)
- CWE-22. Source `L pathtraversal/ProfileUploadRetrieval.java:99` (`request.getParameter("id")`). Sink `:100-101` (`new File(catPicturesDirectory, id + ".jpg")`), file read at `:106` and `:112`.
- Flow: `id -> filter on raw query string (:93-97) -> getParameter decodes -> new File(dir, id+".jpg"):100 -> copyToByteArray:106`
- Why: the filter inspects the raw query string for `..` and `/`, but `getParameter` URL-decodes afterwards, so `..%2F` passes the filter and then resolves to `../`. The `.jpg` suffix still allows the secret file the lesson plants (`:71-73`).
- Fix: validate the decoded value against `^\d{1,2}$` and verify `catPicture.getCanonicalPath().startsWith(catPicturesDirectory.getCanonicalPath())`.

---

## WG-DESER (CWE-502)

### WG-DESER-01 (`POST /InsecureDeserialization/task`)
- CWE-502. Source `L deserialization/InsecureDeserializationTask.java:34` (`@RequestParam String token`). Sink `:45` (`ois.readObject()`), stream built at `:42-43`.
- Flow: `token -> base64 decode (:40,:43) -> new ObjectInputStream -> readObject:45`
- Why: the class check (`instanceof VulnerableTaskHolder`, `:46`) runs after `readObject` returns, so deserialization (and any gadget in the classpath, or the lesson's own `VulnerableTaskHolder` that sleeps on read) has already run.
- Fix: do not accept Java serialization from clients; use JSON with a fixed DTO, or set an `ObjectInputFilter` allow-list before reading.

```java
ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.Task;!*"));
```

---

## WG-JWT (CWE-347, 345, 321)

The lesson uses jjwt 0.9.1 (`pom.xml:86`). In that version `Jwts.parser().setSigningKey(k).parse(token)` returns an unsigned token (`alg: none`) without verifying anything; only `parseClaimsJws` requires a signature. That drives 03 and 05.

### WG-JWT-01 (secret key, `POST /JWT/secret`)
- CWE-321. Source `L jwt/JWTSecretKeyEndpoint.java:61` (`token`). Sink `:63` (`setSigningKey(JWT_SECRET)`); key defined at `:37-38` from the 5-word list at `:34-36`.
- Flow: `token -> parseClaimsJws:63 verified with a key chosen from 5 words in source`
- Why: the HMAC key is one of five dictionary words stored in source, and `/JWT/secret/gettoken` (`:43-57`) hands out a token signed with it. Offline guessing finds the key, and the attacker then signs any claims.
- Fix: a random 256-bit key from configuration or a secret store, never a word list.

### WG-JWT-02 (votes, hard-coded key, `GET /JWT/votings`)
- CWE-321. Source `L jwt/JWTVotesEndpoint.java:135` (`access_token` cookie). Sink `:56` (`JWT_PASSWORD = BASE64.encode("victory")`), used at `:118`, `:141`, `:177`, `:200`.
- Flow: `cookie -> Jwts.parser().setSigningKey(JWT_PASSWORD):141 where key is the literal "victory"`
- Why: the signing key is a constant in the repository and a dictionary word; anyone with the source can mint tokens.
- Fix: load a generated key from configuration.

### WG-JWT-03 (votes, unsigned token accepted, `POST /JWT/votings`)
- CWE-347. Source `JWTVotesEndpoint.java:195`. Sink `:200` (`Jwts.parser().setSigningKey(..).parse(accessToken)`), `admin` claim read at `:202`. Same pattern at `:141` and `:177`.
- Flow: `cookie -> parse():200 (no signature required) -> claims.get("admin"):202 -> votes reset`
- Why: a token with header `alg: none`, no signature and `admin: true` is parsed as valid, so the admin-only reset runs.
- Fix: `parseClaimsJws(accessToken)` (rejects unsigned), and pin the algorithm.

### WG-JWT-04 (refresh, hard-coded key, `POST /JWT/refresh/checkout`)
- CWE-321. Source and sink `L jwt/JWTRefreshEndpoint.java:46` (`JWT_PASSWORD = "bm5n3SkxCX4kKRy4"`), used at `:73`, `:91`, `:121`.
- Flow: `literal key (:46) -> signWith:73 / setSigningKey:91`
- Why: the key is a literal in the repository; token forgery needs no cracking.
- Fix: external generated key.

### WG-JWT-05 (refresh, unsigned token accepted, `POST /JWT/refresh/checkout`)
- CWE-347. Source `JWTRefreshEndpoint.java:86` (`Authorization` header). Sink `:91` (`.parse(token.replace("Bearer ", ""))`).
- Flow: `Authorization -> parse():91 -> claims user:93 -> "Tom" check:94`
- Why: `parse` accepts `alg: none`; the code even detects it (`:95`) but treats it as success. Setting `user: Tom` in an unsigned token passes.
- Fix: `parseClaimsJws`, reject any token whose header algorithm is not the expected one.

### WG-JWT-06 (refresh token not bound to the account, `POST /JWT/refresh/newToken`)
- CWE-345. Source `JWTRefreshEndpoint.java:123` (`refresh_token` from body; the expired token's claims are read at `:125`). Sink `:131-133` (`validRefreshTokens.contains(refreshToken)` then `createNewTokens(user)`).
- Flow: `expired token user claim (:125) + any valid refresh_token (:126) -> validRefreshTokens.contains:131 -> new tokens for that user:133`
- Why: refresh tokens are in a flat list with no owner. Any account's refresh token mints fresh tokens for whichever username is in the supplied (expired) access token, so a stolen or logged expired token for another user is enough.
- Fix: store `Map<refreshToken, username>` and require `map.get(token).equals(user)`, and expire entries.

### WG-JWT-07 (`kid` header, `POST /JWT/kid/delete`)
- CWE-347. Source `L jwt/claimmisuse/JWTHeaderKIDEndpoint.java:58` (`token`; `kid` read at `:70`). Sink `:76` (key lookup `SELECT key FROM jwt_keys WHERE id = '"+kid+"'`) feeding verification at `:86`.
- Flow: `token header.kid (:70) -> concatenated SQL (:76) -> key bytes returned (:78) -> HMAC verify:86`
- Why: the verification key is chosen by an attacker-controlled header value, and the lookup can be made to return an attacker-chosen value (`' UNION SELECT '<b64 key>' --`). The attacker then signs the token with that key.
- Fix: `prepareStatement("SELECT key FROM jwt_keys WHERE id = ?")` and accept only known key ids.
- Same line, second class: see WG-EXTRA-01.

### WG-JWT-08 (`jku` header, `POST /JWT/jku/delete`)
- CWE-347. Source `L jwt/claimmisuse/JWTHeaderJKUEndpoint.java:50` (`token`; `jku` read at `:56`). Sink `:57` (`new JwkProviderBuilder(new URL(jku.asString()))`), key used at `:59-60`.
- Flow: `token header.jku -> URL:57 -> remote JWKS fetched -> public key:59 -> verify:60`
- Why: the key source is named by the token itself, so an attacker hosts a JWKS with their own key and signs tokens with it; verification succeeds.
- Fix: ignore `jku` and use a fixed, configured JWKS URL or a host allow-list.
- Same line, second class: see WG-EXTRA-02.

No server-side instance: `JWTDecodeEndpoint.java` (string compare), `JWTQuiz.java` (string compare), `votes/Vote.java`, `votes/Views.java`.

---

## WG-IDOR (CWE-639, 285)

### WG-IDOR-01 (view another profile, `GET /IDOR/profile/{userId}`)
- CWE-639. Source `L idor/IDORViewOtherProfile.java:43` (`@PathVariable userId`). Sink `:51` (`new UserProfile(userId)`).
- Flow: `userId (path) -> compared to session id only to detect the attempt (:49) -> new UserProfile(userId):51 -> profileToMap():58`
- Why: any authenticated session can request any numeric id and receives that profile; there is no check that the id belongs to the caller. `:49` only decides which feedback to show.
- Fix: derive the id from the session and ignore the path value, or return 403 when `!userId.equals(authUserId)`.

### WG-IDOR-02 (edit another profile, `PUT /IDOR/profile/{userId}`)
- CWE-639. Source `L idor/IDOREditOtherProfile.java:43` (`userId` path, `userSubmittedProfile` body). Sink `:55-56` (`setColor`, `setRole` from the body on a profile built from the path id at `:51`).
- Flow: `path userId + body {userId,color,role} -> UserProfile(userId):51 -> setColor/setRole:55-56 -> stored in session:58`
- Why: the handler builds a profile for the path id and applies attacker-chosen `role` and `color` when the body id differs from the caller's, with no ownership or privilege check. Role and colour are also mass-assigned from the body.
- Fix: reject when the target id is not the caller's, and bind only an allow-listed DTO (no `role`).
- Not counted: `IDORViewOwnProfile` and `IDORViewOwnProfileAltUrl` read only the session id; `IDORLogin` checks credentials against in-memory test data; `IDORDiffAttributes` compares strings.

---

## WG-SSRF (CWE-918): no real server-side instance

- `L ssrf/SSRFTask1.java:24-45`: `url` is matched against two fixed strings (`images/tom.png`, `images/jerry.png`) and never fetched. No sink.
- `L ssrf/SSRFTask2.java:34-36`: the only outbound call, `new URL(url).openStream()` at `:36`, is guarded by `url.matches("http://ifconfig\\.pro")`. `String.matches` requires a full match and the dot is escaped, so the only accepted value is the constant `http://ifconfig.pro`; the attacker cannot choose the destination. See WG-EXTRA-04.

The lesson's flaw is only simulated here, so I record zero documented SSRF flaws.

---

## Extras (beyond the documented list)

Criterion: attacker-controlled input reaches the sink with no effective sanitisation, shown by trace.

| ID | Location | CWE | Verdict | Reason |
|---|---|---|---|---|
| WG-EXTRA-01 | `L jwt/claimmisuse/JWTHeaderKIDEndpoint.java:76` | 89 | TP | `kid` from the token header (`:70`) is concatenated into `executeQuery` (`:75-76`) with no escaping; classic SQL injection in addition to the JWT flaw 07. |
| WG-EXTRA-02 | `L jwt/claimmisuse/JWTHeaderJKUEndpoint.java:57` | 918 | TP | The server fetches the URL taken from the unverified `jku` header (`:56-58`) with no host allow-list, so the attacker makes it request any host, including internal ones. Also the cause of flaw 08. |
| WG-EXTRA-03 | `L deserialization/SerializationHelper.java:23` | 502 | FP | `fromString` calls `readObject` on its argument, but I found no caller anywhere under `src/main/java` (a text search for `SerializationHelper` finds only its own file). No input reaches it. Dead code. |
| WG-EXTRA-04 | `L ssrf/SSRFTask2.java:36` | 918 | FP | `openStream()` is reachable only after a full-string match against the constant `http://ifconfig.pro` (`:34`). The request parameter cannot change the destination. |
| WG-EXTRA-05 | `L sqlinjection/introduction/SqlInjectionLesson8.java:138` | 89 | FP | `log()` builds an `INSERT` from the attacker's query text, but first replaces every `'` with `"` (`:132`). H2 string literals use only `'` and have no backslash escape, so the value cannot leave its literal. The time value is server-generated. |
| WG-EXTRA-06 | `L pathtraversal/ProfileUploadBase.java:70` | 22 | FP | `new File(home, "/PathTraversal/" + username)`: `username` comes from `@CurrentUsername` and is restricted at registration to `[a-z0-9-]*` (`container/users/UserForm.java:19`), so no separators or dots reach the path. The same value is used at `:103`. |
| WG-EXTRA-07 | `L sqlinjection/introduction/SqlInjectionLesson2.java:58` | 79 | FP | The submitted query is appended to an HTML `<span>` in the response. It is echoed only to the same caller's own POST response (no stored copy, no shared view), and cross-site delivery needs a script running in the target origin to render the JSON, which a plain cross-site form post does not give. Self-reflection, not exploitable against another session. |
| WG-EXTRA-08 | `L sqlinjection/introduction/SqlInjectionLesson3.java:54` | 79 | FP | Same pattern and same reasoning as 07 (own request echoed to own response). |
| WG-EXTRA-09 | `L sqlinjection/introduction/SqlInjectionLesson4.java:52` | 79 | FP | Same pattern and same reasoning as 07. |

Observed but out of the class list and not scored: `SqlInjectionLesson10b.java:90-102` compiles submitted Java source with `javax.tools` (it is compiled, not executed, but it is still a code-handling path worth a separate CWE-94 review), and `IDORLogin.java:35,41` holds hard-coded lesson credentials.
