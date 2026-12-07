---
name: cookie-security
description: Cookie-jar and cookie-attribute attacks. Covers subdomain cookie tossing/fixation, cookie-jar overflow to evict HttpOnly or CSRF cookies, cookie bombing for DoS or XS-Leak oracles, __Host-/__Secure prefix bypasses, SameSite weaknesses, and cookie-crypto/signing flaws. Triggers: cookies shared across subdomains, session or CSRF-token cookies, missing SameSite/HttpOnly/prefixes. Use when cookie scoping or integrity enables session hijack, CSRF, or account takeover.
---

# cookie-security — consolidated hunting skill

> **Consolidated skill (card-built).** Folded from the methodology/cards/vuln library; card sources are cited inline. The cards directory under the engagement tree is left intact.

# ═══ Technique cards (folded from methodology/cards/vuln) ═══

This skill consolidates the cookie attack surface: cookie-jar capacity abuse, cross-subdomain scoping/fixation, and the full attribute/prefix/parsing/crypto playbook for stealing, overwriting, or forging cookies toward session hijack, CSRF bypass, and account takeover.

**Grouped index** (scan this first)

- **Umbrella / start here**
  - *Cookies Hacking* — master reference: SameSite/HttpOnly/Secure flags, `__Host-`/`__Secure-` prefix bypasses, parser differentials, padding/ECB/static-key/public-key crypto forgery, session puzzling.
- **Cookie-jar capacity abuse**
  - *Cookie Bomb (Client-Side DoS)* — overflow the Cookie header to lock one victim out (400/431); pivot to XS-Leak oracle.
  - *Cookie Jar Overflow* — with XSS, flood the per-domain jar to evict an HttpOnly cookie, then recreate it attacker-controlled.
- **Scoping & fixation**
  - *Cookie Tossing* — from a controlled/XSS'd subdomain, set a `Domain=`-scoped cookie onto the parent to fixate session/CSRF state or force the victim into the attacker's account.

**Overlap & dedup** (nothing is deleted — this only guides reading)

- *Cookies Hacking* is the canonical overview and restates the jar-overflow, tossing, and cookie-bomb primitives inline. Treat it as the **primary map**; treat each of the other three as the **deep-dive primary** for its own primitive and skip the summarized versions inside *Cookies Hacking*.
- *Cookie Jar Overflow* and *Cookie Tossing* cross-reference each other and share the "defeat duplicate same-name-cookie protection by eviction" chain. For the eviction mechanic itself, *Cookie Jar Overflow* is **primary**; the copy in *Cookie Tossing*'s Bypasses section is **supplementary**.

**Canonical:** no two cards are true near-duplicates — each covers a distinct primitive (DoS vs. eviction vs. scoping vs. the crypto/parsing umbrella), so all four are retained as-is.

**Cross-refs** (full text in sibling skills): cookie-bomb + onerror XS-Leak oracle → `xs-leaks`; browser-extension permissions → `browser-extension`.

## Cross-references (full text lives in the sibling skill)

- `browext-permissions-and-host_permissions.md` — primary home: `browser-extension` skill
- `cookie-bomb---onerror-xs-leak.md` — primary home: `xs-leaks` skill

## Cards

<!-- card:cookie-bomb.md -->
### ▸ Cookie Bomb (Client-Side DoS)
*source: `methodology/cards/vuln/cookie-bomb.md`*

# Cookie Bomb (Client-Side DoS)

`pentesting-web/hacking-with-cookies/cookie-bomb.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/hacking-with-cookies/cookie-bomb.md)

> Filling a victim's cookie jar for a target origin makes their subsequent requests carry an oversized Cookie header, which intermediaries/apps reject — locking out that one user while others are unaffected.

## Fire when you see (fingerprints)
- App or intermediary (CDN/proxy/server) that rejects requests with an oversized Cookie / request header (e.g. 400/431)
- Any mechanism letting an attacker set cookies in the victim's browser for the target origin
- Cookies scoped broadly (parent domain) so they apply across related subdomains
- Reflected/attacker-controllable cookie-setting via query param, path, or related-subdomain write


## Detection
- Set many/large cookies for the origin, then issue a normal request and observe a rejection due to oversized Cookie header
- Confirm the lockout is user-specific — other users remain unaffected
- Test broad cookie scope to see if related subdomains are also affected


## Exploitation
- Induce the victim's browser to store enough cookie data that requests to the target origin exceed header-size limits
- Use broad (parent-domain) cookie scope to extend lockout across related subdomains
- Delivered so only the targeted user's requests fail (persistent per-user DoS until cookies cleared)


## Escalation
- Scope cookies to a parent domain to lock the user out of multiple subdomains at once
- If only one branch of a cross-origin request fails, pivot to the cookie-bomb + onerror XS-Leak oracle for information disclosure


## Payloads
```
Many oversized Set-Cookie / document.cookie writes scoped to the target (parent) domain to overflow the Cookie header
```


## Notes
- This page covers the denial-of-service outcome only; the XS-Leak page covers the information-disclosure oracle
- HackerOne report 57356 is a practical example
- Background: FileDescriptor, 'The Cookie Monster in Your Browsers'


## Related
- cookie-bomb + onerror XS-Leak oracle (xs-search/cookie-bomb-+-onerror-xs-leak.md)
- Cookie tossing / cookie injection
- Client-side DoS

---

<!-- card:cookie-jar-overflow.md -->
### ▸ Cookie Jar Overflow
*source: `methodology/cards/vuln/cookie-jar-overflow.md`*

# Cookie Jar Overflow

`pentesting-web/hacking-with-cookies/cookie-jar-overflow.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/hacking-with-cookies/cookie-jar-overflow.md)

> With JS execution in an origin, flood the per-domain cookie jar past the browser cap to evict an existing (even HttpOnly) cookie, then recreate it with attacker-controlled, non-HttpOnly data.

## Fire when you see (fingerprints)
- Attacker already has JS execution in the victim origin (XSS)
- Target relies on an HttpOnly session cookie set via Set-Cookie
- Cookie scope observable in Burp/DevTools (Path, Domain, Priority, prefixes, Partitioned)
- Chromium target (~180-cookie per-domain limit per jar)


## Detection
- Enumerate current visible cookie count via document.cookie.split(/; */).length after each write; watch for a plateau indicating eviction began
- Capture the original Set-Cookie first and note Path, Domain, Priority, prefix (__Host-/__Secure-), and Partitioned flag before overflowing


## Exploitation
- Loop document.cookie writes with junk cookies until the visible count stops growing (eviction), going slightly above the plateau to also force eviction of hidden HttpOnly cookies
- Evict-then-recreate: after eviction, set a new cookie of the same name/scope without HttpOnly carrying attacker-controlled value (e.g. session fixation / value injection)
- Must match original scope (name + Path + host/Domain behavior) or you only create a sibling cookie and the server receives both


## Escalation
- Overwriting HttpOnly session cookie value -> session fixation / account context control
- If only a sibling cookie is created, chain with cookie tossing so ordering/parsing rules make the attacker cookie win


## Bypasses
- Evicting an HttpOnly cookie that JS cannot read or modify in place — the primitive is evict + recreate, not direct modification
- Going above the visible plateau to evict hidden (HttpOnly) cookies not shown by document.cookie


## Payloads
```
for (let i=0;i<400;i++){document.cookie=`junk${i}=${"A".repeat(32)}; Path=/`; ...break when visible count stops changing}
for (let i=0;i<250;i++){document.cookie=`junk${i}=${crypto.randomUUID()}; Path=/app; Secure`;} then document.cookie=`session=attacker-controlled; Path=/app; Secure`;
```


## Tools
- Burp
- Chrome DevTools


## Notes
- Do NOT hardcode 700 cookies — threshold is browser-dependent; Chromium currently caps at 180 per domain per (un)partitioned jar
- Eviction is LRU-like, not strictly oldest-first; Secure/high-Priority and recently-used session cookies resist eviction
- Partitioned/CHIPS cookies isolate jars — overflowing one embedding context won't evict another's cookie
- __Host-/__Http-/__Host-Http- prefixed cookies: JS may evict but cannot recreate a conforming same-named replacement via document.cookie


## Related
- cookie-tossing.md
- XSS
- session fixation

---

<!-- card:cookie-tossing.md -->
### ▸ Cookie Tossing
*source: `methodology/cards/vuln/cookie-tossing.md`*

# Cookie Tossing

`pentesting-web/hacking-with-cookies/cookie-tossing.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/hacking-with-cookies/cookie-tossing.md)

> An attacker who controls (or has XSS on) a subdomain sets a Domain-scoped cookie onto the parent domain, fixating the victim's session/CSRF state or forcing them into the attacker's account.

## Fire when you see (fingerprints)
- Session or CSRF cookie set without the __Host- prefix
- Cookies carrying an explicit Domain=.example.com attribute (shared across subdomains)
- Attacker-controllable subdomain, or XSS on any subdomain, under the same parent domain
- Session cookie value does NOT change after login (enables fixation)
- Server framework that silently selects one of two same-named duplicate cookies


## Detection
- Set document.cookie="session=...; domain=.example.com; path=/" from a subdomain and observe it reaching the parent app
- Send two cookies of the same name with different values and observe which the server picks
- Check whether the session cookie rotates on login (if not -> fixation possible)
- Check whether a pre-login/unauthenticated cookie's CSRF token survives into the authenticated session


## Exploitation
- Fixate victim's cookie to the attacker's account so victim's actions (searches, payment details) land in attacker's account
- Session fixation: plant a known session cookie, wait for victim login, reuse it as the victim
- OAuth hijack: malicious cookie scoped to selected authorization endpoints makes the victim authorize under the attacker's session
- CSRF-token fixation: set a known CSRF token value (or harvest a server-generated unauth one) then forge requests with that known token
- Path-specific tossing: set the malicious cookie on a more specific Path so it is sent FIRST only on that path


## Escalation
- Cookie fixation -> account takeover of victim's submitted data / full OAuth authorization under attacker identity


## Bypasses
- Defeat 'reject duplicate same-name cookies' server protection via cookie-jar-overflow: force eviction of the legit cookie, then set the malicious one alone
- URL-encode the cookie NAME when a front-end protection compares raw names but the back end decodes them
- Order the duplicate to win: set it earlier (older creation time) or with a more specific path (RFC 6265 ordering: longer path first, then older first)


## Payloads
```
document.cookie="session=1234; Path=/app/login; domain=.example.com"
Cookie: iduser=MoreSpecificAndOldestCookie; iduser=LessSpecific;
```


## Notes
- A host may only set a Domain cookie for itself or a parent domain, never an unrelated domain
- RFC 6265: matching cookies ordered by descending path length then ascending creation time; servers should not rely on this order
- Defense: __Host- prefix forces Secure + Path=/ + no Domain = host-only, blocking subdomain tossing
- Original notes credited to @blueminimal


## Related
- cookie-jar-overflow.md
- cookie-bomb.md
- oauth
- csrf
- session-fixation

---

<!-- card:hacking-with-cookies.md -->
### ▸ Cookies Hacking
*source: `methodology/cards/vuln/hacking-with-cookies.md`*

# Cookies Hacking

`pentesting-web/hacking-with-cookies/README.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/hacking-with-cookies/README.md)

> Attacks on cookie attributes, prefixes, parsing, and cryptography that let an attacker steal, overwrite, forge, or smuggle cookies to hijack sessions, bypass CSRF/prefix protections, and take over accounts.

## Fire when you see (fingerprints)
- Set-Cookie with SameSite=None / missing SameSite / HttpOnly / Secure flags
- __Host- or __Secure- prefixed cookies
- Session cookie unchanged across logins / reflects username pattern (ECB/static-key artifacts)
- Base64 or hex cookie value whose decoded length is a multiple of 8 or 16 bytes and changes with input
- Cookie header parsed by Java (Jetty/Tomcat/Undertow) or Python (Zope/cherrypy/web.py/aiohttp/bottle/webob) servers
- $Version=1 / $Domain / $Path RFC2109/2965 legacy cookie attributes honored
- Django / framework that trims Unicode whitespace on cookie keys
- stay-logged-in / remember-me / role / share-token cookie that is encrypted and echoed
- Endpoint reflecting raw Cookie header or session ID (phpinfo(), debug block, TRACE, HTML comments)
- Same host answering on multiple ports / plain HTTP / path-mounted apps
- Node.js app exposing Math.random()-derived values in pre-auth flow (HFS 3.x pattern)
- Pre-auth flows storing identity in session (forgot-password, registration step1, MFA step1)
- GlobalProtect portal /ssl-vpn/login.esp with authentication-override cookies (portal-userauthcookie)


## Detection
- Decode (base64/hex) cookies and inspect fields; modify a field and test whether server enforces integrity
- Basic checks: same cookie each login, cookie valid after logout, cookie valid on 2 devices, cookie valid after password change
- Create multiple near-identical usernames to infer the cookie algorithm; look for ECB repeated-block patterns (long 'aaaa...' username)
- Padding-oracle detection with padbuster; identify error vs valid condition
- SameSite CSRF window: test if a recently-set no-SameSite cookie rides a top-level cross-site POST (Lax-allowing-unsafe, ~2 min)
- Prefix bypass probing in Burp: leading Unicode whitespace (U+2000/U+0085/U+00A0), $Version=1 first in Cookie header, duplicate-name first-vs-last-wins
- Enumerate other ports/schemes/path-mounted apps on the exact host name; check plain-HTTP answer and header/cookie reflection
- Session puzzling: start a pre-auth flow with victim's identifier, stop before completion, then request authed pages in the same session
- For encryption oracle: list encrypted-looking values, cross-put encrypt-feature output where a token is expected and vice-versa


## Exploitation
- Session hijacking (steal cookie), session fixation (victim logs in with attacker cookie; no rotation on login), session donation (victim uses attacker session)
- HttpOnly bypass: fetch a page that reflects cookie in body (phpinfo, debug, echoed session ID in HTML comments) via XSS, regex secret, exfiltrate
- Cookie Jar overflow to overwrite HttpOnly cookies; Cookie Smuggling / Cookie Sandwich to exfiltrate HttpOnly cookies
- Cross-Site Tracing: TRACE method reflects sent cookies (legacy; IE6 SP2 \r\nTRACE bypass)
- __Host-/__Secure- prefix overwrite: Cookie Crumbles parser discrepancies (name with leading/both-ends '='), PHP leading-char->underscore replacement
- Unicode whitespace cookie-name smuggling: prepend U+2000 etc so browser allows setting from subdomain but backend str.strip() normalizes to __Host-name; duplicate-name last-wins overwrites legit cookie
- Legacy $Version=1 cookie splitting on Java backends to inject a forged __Host- entry
- Empty-name cookie manipulation: setting '=a=b' makes servers interpret a=b; Chrome surrogate-codepoint corruption (\ud800=meep)
- Cookie smuggling via quoted values with semicolons (RENDER_TEXT="...; JSESSIONID=..."); cookie injection via Undertow/Zope/SimpleCookie delimiter gaps -> spoof CSRF-token cookie
- Same-host weaker service (other port/scheme/path) to steal or overwrite/inject session & CSRF cookies (Path is not a security boundary; port ignored even for __Host-)
- Session puzzling: identity stored in session by pre-auth flow trusted by authed pages -> log in as victim
- Decoding/manipulating unsigned cookies; Padding Oracle (padbuster) decrypt+forge; CBC-MAC null-IV signature forgery; ECB block rearrangement to forge admin
- Encryption oracle: use an encrypt feature (invalid-email notification cookie) + decrypt feature to forge stay-logged-in=administrator by block alignment
- Static-key cookie forgery: app encrypts predictable user ID under global hardcoded key (e.g. IDEA+hex) -> mint cookie for any ID (1=admin) offline
- Public-key cookie forgery: server treats successful private-key decryption as auth with no signature/MAC -> encrypt forged plaintext with public key from TLS cert/JWKS (GlobalProtect authentication override)
- Key recovery from leaked Math.random(): pre-auth session cookie stores Math.random() that also seeded fallback signing key -> Z3 V8 PRNG state recovery -> sign forged session


## Escalation
- Prefix overwrite -> CSRF token override, session fixation, or stored XSS if cookie value reflected
- Cookie injection of spoofed CSRF-token cookie -> CSRF-protection bypass / authorization bypass on backends that trust passed cookies
- Encryption/static-key/public-key forgery -> full authentication bypass / admin account takeover (no credentials)
- Session puzzling -> login as victim / privilege escalation; HFS key recovery -> account takeover after checking server-side session checks (timestamp, IP binding, admin network restriction)
- Same-host cookie theft -> steal main app session even when HttpOnly (via reflecting debug/phpinfo/TRACE service)


## Bypasses
- Lax-allowing-unsafe compatibility mode for recently-set SameSite-less cookies (top-level cross-site POST, ~2 min)
- Leading Unicode whitespace (U+0085 NEL, U+00A0 NBSP, U+2000-U+200A, U+2028/2029, U+202F, U+205F, U+3000) to forge __Host-/__Secure- prefix
- $Version=1 legacy RFC2109 parsing (phantom version cookie) to split/reparse Cookie header and bypass WAF/prefix checks
- Quoted-string escape unescaping: "\e\v\a\l\(..." decodes to eval(...) to bypass WAF value analysis
- Comma as cookie separator + spaces/tabs around '=' to bypass cookie-name blocklists ($Version=1; foo=bar, admin = qux -> foo & admin)
- Cookie splitting across multiple Cookie headers joined by backend (name=eval('test// + comment') ) to bypass WAF
- Cookie Sandwich: $Version=1 + open-quote param + reflected victim cookie + close-quote param to steal HttpOnly cookie
- Safari blocks multibyte unicode whitespace but allows single-byte U+0085/U+00A0 - cross-test browsers


## Payloads
```
document.cookie = `${String.fromCodePoint(0x2000)}__Host-name=injected; Domain=.example.com; Path=/;`
document.cookie = `$Version=1,__Host-name=injected; Path=/somethingreallylong/; Domain=.example.com;`
Cookie: __Host-name=Real;  __Host-name=<img src=x onerror=alert(1)>;
document.cookie = "=test value;"  (empty-name cookie manipulation)
setCookie("", "a=b")  -> server reads cookie a=b
RENDER_TEXT="hello world; JSESSIONID=13371337; ASDF=end";  (quoted-value smuggling)
$Version=1; document.cookie=`param1="start`; document.cookie=`param2=end";`  (Cookie Sandwich)
Cookie: name=eval('test//  \n Cookie: comment')  -> name=eval('test//, comment')
padbuster http://web.com/index.php <COOKIE> 8 -cookies auth=<COOKIE> -plaintext user=administrator
openssl s_client -connect <target>:443 -showcerts </dev/null ; python3 forge_cookie.py --target <t> --context both --user admin
fetch('/index.php?module=Touch&action=ws') ... regex <!-- startscrmprint -->...<!-- stopscrmprint --> and exfil (HttpOnly bypass via echoed session ID)
```


## Tools
- Burp Suite
- CookiePrefixBypass.bambda (Burp Custom Action)
- padbuster (padding oracle decrypt/forge)
- V8 randomness predictor (PwnFunction) + Z3 for Math.random() state recovery
- openssl s_client (retrieve cert chain for public-key cookie forgery)
- forge_cookie.py (CVE-2026-0257 GlobalProtect PoC)


## Notes
- Cookies are scoped by host name, not origin: port gives no isolation (even __Host-), non-Secure cookie sent over http://, Path is not a security boundary.
- __Host- prevents broader Domain and non-root Path but cannot isolate services on the exact same host.
- Base64 is not encryption - always decode and test integrity enforcement.
- Core of prefix bypasses is RFC6265 octet-vs-string gap: browsers send bytes, servers decode/normalize/trim; many frameworks resolve duplicate names last-wins.
- A valid forged signature alone is not takeover: verify server-side session checks (timestamp, IP binding, account lookup, admin network restriction) first.
- Mitigation: prefer server-side sessions or authenticated encryption/signatures with anti-replay; never mint auth cookies by encrypting predictable IDs with a reusable key or by treating decryption-success as authentication.


## Diagrams to review (not in text)
- `../../images/image (6) (1) (1) (1) (1).png` — Cookie Crumbles research figure showing parser discrepancy where lookalike cookie names (name with '=' at beginning or both ends) are accepted and treated as the protected __Host- name. Look for the exact malformed cookie-name syntax that the backend normalizes to the protected name.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (6) (1) (1) (1) (1).png
- `../../images/image (7) (1) (1) (1) (1).png` — PHP figure showing characters prepended to a cookie name that PHP replaces with underscores, allowing overwrite of __HOST- cookies. Look for which leading characters map to underscore and the resulting normalized name.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (7) (1) (1) (1) (1).png


## Related
- cookie-jar-overflow.md
- cookie-tossing.md
- cookie-bomb.md
- xs-search/cookie-bomb-+-onerror-xs-leak.md
- hacking-jwt-json-web-tokens.md
- csrf-cross-site-request-forgery.md (Lax-by-default recent-cookie POST window)
- account-takeover.md (session idle/absolute timeout)
- login-bypass/
- postmessage-vulnerabilities (predicting Math.random callback tokens)
- proxy-waf-protections-bypass.md ($Version phantom cookie WAF bypass)

---

