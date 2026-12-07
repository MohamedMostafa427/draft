---
name: waf-bypass
description: WAF and proxy-protection bypass. Normalization and parser-differential tricks (encoding, casing, path/segment confusion, chunked/HPP, header anomalies) that let a payload slip past an edge filter yet still reach and execute at the origin, plus path-based authorization and smuggling overlaps. Triggers: a WAF/CDN rejecting obvious payloads, observable differences between edge and origin parsing. Use when a known injection is blocked by a filter and you need origin-reaching encodings.
---

# waf-bypass — consolidated hunting skill

> **Consolidated skill (card-built).** Folded from the methodology/cards/vuln library; card sources are cited inline. The cards directory under the engagement tree is left intact.

# ═══ Technique cards (folded from methodology/cards/vuln) ═══

_1 technique card folded into this skill:_

- `proxy-waf-protections-bypass.md`

## Cross-references (full text lives in the sibling skill)

- `403-and-401-bypasses.md` — primary home: `auth-bypass` skill
- `other-js-tricks.md` — primary home: `xss` skill
- `postgresql-injection.md` — primary home: `sqli` skill
- `special-http-headers.md` — primary home: `special-http-headers` skill

## Cards

<!-- card:proxy-waf-protections-bypass.md -->
### ▸ Proxy / WAF Protections Bypass
*source: `methodology/cards/vuln/proxy-waf-protections-bypass.md`*

# Proxy / WAF Protections Bypass

`pentesting-web/proxy-waf-protections-bypass.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/proxy-waf-protections-bypass.md)

> Exploits parsing/normalization discrepancies between a reverse proxy or WAF and the backend so that denied paths, blocked payloads, and bot controls are bypassed while the origin still reaches the protected handler or reconstructs the attack string.

## Fire when you see (fingerprints)
- Nginx reverse proxy with `location = /admin` / `deny all` ACLs fronting Node/Express, Flask, Spring Boot, or PHP-FPM
- PHP-FPM behind nginx `location ~ \.php$` fastcgi_pass
- WAF present (AWS WAF, Azure WAF/CRS, Akamai, Cloudflare, Imperva, ModSecurity v2/v3) in front of an origin
- ModSecurity v3 <=3.0.12 (REQUEST_FILENAME/REQUEST_BASENAME/PATH_INFO rules)
- First URL path segment selects tenant/app/permission domain (e.g. /proxy/<service>/, /api/auth/public/ prefix allowlists)
- Java servlet containers (Jetty/Tomcat/Undertow) that strip `;` path params
- Auth subrequest/map built from $request_uri while routing uses $uri
- Loopback/internal service trusting Host / X-Forwarded-Host / Forwarded as proof of local origin
- application/json, application/xml, multipart/form-data endpoints behind a WAF
- Endpoint reachable with both x-www-form-urlencoded and multipart bodies (e.g. forgot-password)
- Origin fingerprints Burp's outbound ClientHello (JA3/JA4, HTTP/2 SETTINGS) vs forwarded browser User-Agent
- Static .js GET paths with auto-caching and weak content inspection
- Cisco Catalyst SD-WAN Manager (j_security_check), WebLogic (/PSEMHUB/), N-able N-central, Oracle PeopleSoft, UniFi OS


## Detection
- Establish denied baseline against protected literal path first, then compare status/body/route for mutated variant (403->200 = bypass)
- Percent-encode exactly one ordinary path char (e.g. /admin -> /%61dmin) keeping rest unchanged; iterate one char at a time incl upper/lower hex and path case
- Send dot-segment traversal after an exempt prefix: /api/auth/public/../../../proxy/internal/admin
- Insert `;` at segment boundaries: /dms;/services/ServerUI vs blocked /dms/services
- Use curl --path-as-is or raw HTTP editor so client does not normalize before transmission
- For WAF body differentials: prove WAF blocks a safe marker in canonical request AND backend echoes marker, then mutate only transport grammar and send exact bytes via raw socket/relay
- Use framework echo servers (WAFFLED) to confirm backend reconstructed the marker in the intended field (avoids calling a WAF parse-failure a bypass)
- TLS: baseline direct-browser vs Burp at tls.peet.ws/api/all; diff ciphers/extensions/JA3/JA4/ALPN/HTTP2 fields; capture ClientHello in Wireshark
- Request-size: send POST/PUT body over WAF inspection limit (AWS 8KB ALB / 64KB CloudFront; Azure 128KB; Akamai 8KB default; Cloudflare 128KB)


## Exploitation
- Nginx ACL pathname-manipulation: append backend-specific chars nginx keeps but backend strips (Node \xA0/\x09/\x0C, Flask \x85/\xA0/\x1F-\x0B, Spring Boot `;`/\x09)
- PHP-FPM path-info bypass: /admin.php/index.php reaches blocked /admin.php
- Raw-vs-normalized URI auth bypass: traversal (..%2f) or one-char percent-encoding gives request two security identities (policy on raw $request_uri, routing on decoded $uri)
- Prefix-exemption allowlist abuse: startsWith('/api/auth/public/') stays exempt while normalization routes to protected upstream
- Service-name grammar gap: regex [a-z]+ misses hyphenated identifiers -> empty/default authz service while routing still reaches the app
- Semicolon path-parameter differential on Jetty/servlet containers + Forwarded quoted-pair (for="127.0.0.\1") to fail-open loopback trust checks
- Exception-path pre-login identity binding: bindUser() before authenticate() with cleanup only in rejection branch; SOAP fault leaves identity bound -> replay authed op with same session
- ModSecurity path confusion: /foo%3f';alert(1);foo= parsed as /foo by WAF (v3<=3.0.12), /backup%2ebak bypasses .bak block (v2)
- AWS WAF malformed-header: header continuation line (\t' or '1'='1' -- ) not parsed by WAF but joined by Node backend
- Structured-body/multipart parser differentials: duplicate boundary= precedence mismatch, fail-open on malformed octets, per-part charset utf16le/ucs2 hiding markers, duplicate sub-headers, --boundary-- trailing-space early-stop
- JSON/XML (WAFFLED) differentials: deform Content-Type so origin still JSON-parses but WAF misclassifies; NUL byte around key/quote/colon; XML misplaced elements / DOCTYPE closure fuzz; content-type interchangeability (urlencoded<->multipart)
- Unicode compatibility (NFKD) WAF bypass of XSS payloads; contextual-WAF multi-decode abuse (Akamai URL-decodes 10x; /* */ comment context)
- Inline-JS first-statement inspection gap: onfocus="(history.length);payload" executes code after `;`; chain with #fragment autofocus for click-less XSS -> $.getScript
- Static .js GET inspection gap: send payload in untrusted header (User-Agent) to a .js path, then request HTML to seed cached variant (header-reflection cache poisoning)
- TLS/JA3-JA4/HTTP2 fingerprint evasion to defeat bot detection on a proxied connection


## Escalation
- Routing bypass to internal handler -> assess reached primitive: SQLi, command injection, JWT secret compromise, sudo abuse (pre-auth RCE as in UniFi OS 'one request to root')
- Trusted-host second bypass: after reaching internal upstream, send Host: 127.0.0.1 / Forwarded loopback to satisfy local-origin check
- Pre-login session identity binding -> full authentication bypass / admin API access (Cisco SD-WAN j_security_check -> API as admin user)
- Parse-error => allow treated as critical: inspection effectively disabled for the whole request
- Click-less attribute XSS behind WAF -> bootstrap phishing/keylogger via $.getScript
- WAF length-limit bypass by padding request body past inspection size so payload rides uninspected


## Bypasses
- Backend-specific non-ASCII path chars per nginx version (table in page)
- curl --path-as-is / raw socket to preserve dot-segments and malformed framing
- Percent-encode single ordinary char; upper vs lower hex; path case variation
- Semicolon path params + RFC quoted-pair backslash in Forwarded header
- Multipart duplicate boundary / per-part utf16le-ucs2 charset / trailing-space closing marker
- JSON Content-Type deformation + NUL token-boundary; XML structural fuzz; urlencoded<->multipart swap
- Unicode NFKD compatibility chars; 10x URL/unicode/hex/octal multi-decode; /* ... */ comment context
- Inline-JS prefixed harmless statement + semicolon
- HTTP/2 downgrade to drop SETTINGS/pseudo-header-order signals; browser cipher profiles to reshape JA3/JA4
- IP rotation via API gateway (fireprox/catspin/ip-rotate/ShadowClone) to defeat IP reputation/rate limits
- Request body over WAF size limit; $Version=1 phantom cookie (see cookies page)


## Payloads
```
/admin.php/index.php
/proxy/allowed/..%2f..%2fproxy/forbidden/api
/%61dmin  (one-char percent-encode)
POST /%6a_security_check HTTP/1.1  (Cisco SD-WAN)
/%50SEMHUB/hub  (WebLogic decodes to /PSEMHUB/)
curl -sk --path-as-is 'https://target/api/auth/public/../../../proxy/internal/admin' -H 'Host: 127.0.0.1'
POST /dms;/services/ServerUI  + Forwarded: for="127.0.0.\1"
http://example.com/foo%3f';alert(1);foo=  (ModSecurity path confusion)
https://example.com/backup%2ebak  (ModSecurity v2 .bak bypass)
X-Query header continuation: \t' or '1'='1' -- (AWS WAF malformed header)
{"q"\x00:"SAFE_MARKER"}  (JSON token-boundary NUL)
＜img src⁼p onerror⁼＇prompt⁽1⁾＇﹥  (NFKD unicode)
akamai.com/?x=<x/%u003e/tabindex=1 autofocus/onfocus=x=self;x['ale'%2b'rt'](999)>
cloudflare.com/?x=<x tabindex=1 autofocus/onfocus="...Object.prototype.toString=x=>999">
onfocus="(history.length);payload" + #forgot_btn
<sCrIpT>alert(XSS)</sCriPt> ; <<script>alert(XSS)</script> ; /?id=1+un/**/ion+sel/**/ect+1,2,3--
python3 http-request-relay/http_relay.py target.example 443 request.raw -s
```


## Tools
- nowafpls (Burp plugin, length padding)
- WAFFLED (grammar-based HTTP/1.1 differential fuzzer + echo servers + raw relay + normalizer) github.com/sa-akhavani/waffled
- Burp 'Bypass Bot Detection' BApp (browser cipher profiles, HTTP/2 downgrade, brute force)
- Burp Repeater 'Send group in parallel' / 'Change body encoding'
- fireprox, catspin, PortSwigger ip-rotate, ShadowClone (IP rotation)
- curl --path-as-is
- tls.peet.ws/api/all (TLS fingerprint echo), Wireshark (ClientHello capture)
- PayloadsAllTheThings XSS filter bypass, OWASP XSS Filter Evasion cheatsheet


## Notes
- Treat parser-differential WAF bypass as a grammar-equivalence problem, not pure signature evasion.
- WAFFLED results are WAF/framework-pair-specific (1,207 bypasses: 557 JSON, 351 multipart, 299 XML) - use mutation classes as a test corpus, not universal payloads.
- Changing only User-Agent does NOT change TLS (JA3) identity; treat TLS+HTTP/2+headers+behavior as one fingerprint.
- Separate TLS 1.3 full handshakes from resumed sessions (ext 35 session_ticket vs ext 41 pre_shared_key) before attributing JA3 change to tooling.
- A 200 from a login handler is not proof - confirm an authenticated session is established or a protected endpoint is callable.
- Fix pattern: canonicalize once before both authz and routing; exact route/method allowlists; authenticate proxy-to-service identity; reject malformed structured bodies (fail closed).


## Related
- http-request-smuggling/README.md
- file-upload/README.md
- cache-deception/README.md
- h2c-smuggling.md
- parameter-pollution.md
- json-xml-yaml-hacking.md
- sql-injection/README.md
- command-injection.md
- hacking-jwt-json-web-tokens.md
- xss-cross-site-scripting/README.md (attribute-only login XSS)
- network-services-pentesting 12346-udp Cisco SD-WAN
- web-api-pentesting.md
- login-bypass/index.html

---

