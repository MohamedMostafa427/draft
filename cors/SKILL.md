---
name: cors
description: CORS misconfiguration and bypass. Covers reflected or wildcard Access-Control-Allow-Origin combined with credentials, null-origin trust, weak regex origin checks, trust in subdomains vulnerable to takeover, and DNS-rebinding to reach internal services. Triggers: ACAO reflecting the Origin header, Access-Control-Allow-Credentials: true, overly permissive preflight responses. Use when a cross-origin page can read authenticated responses it should not.
---

# cors — consolidated hunting skill

> **Consolidated skill (card-built).** Folded from the methodology/cards/vuln library; card sources are cited inline. The cards directory under the engagement tree is left intact.

# ═══ Technique cards (folded from methodology/cards/vuln) ═══

_1 technique card folded into this skill:_

- `cors-bypass.md`

## Cross-references (full text lives in the sibling skill)

- `domain-subdomain-takeover.md` — primary home: `subdomain` skill
- `grpc-web-pentest.md` — primary home: `grpc-web` skill
- `sensitive-information-exfiltration.md` — primary home: `misc` skill
- `xs-search.md` — primary home: `xs-leaks` skill
- `xssi-cross-site-script-inclusion.md` — primary home: `xssi` skill

## Cards

<!-- card:cors-bypass.md -->
### ▸ CORS - Misconfigurations & Bypass
*source: `methodology/cards/vuln/cors-bypass.md`*

# CORS - Misconfigurations & Bypass

`pentesting-web/cors-bypass.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/cors-bypass.md)

> Weak CORS/ACAO policies let a malicious origin read authenticated cross-origin responses (steal data), and DNS rebinding / network-position tricks turn a victim browser into a proxy into internal apps.

## Fire when you see (fingerprints)
- Response header Access-Control-Allow-Origin reflecting the request Origin value
- Access-Control-Allow-Credentials: true present (prerequisite for most real attacks)
- ACAO: null accepted (dev whitelist)
- Regex/prefix/suffix/substring Origin validation (vulnerable to crafted hostnames)
- Missing Vary: Origin header (cacheable malicious response)
- Endpoints reflecting custom headers (e.g. X-User-id) into body
- JSONP-capable endpoints (accept callback= param, return application/javascript)
- Intranet/IP-authenticated apps reachable from victim's network
- Apps exposing sensitive JSON to authenticated XHR


## Detection
- Send Origin: https://attacker.com and check if ACAO echoes it with ACAC:true
- Test Origin: null via sandboxed iframe (data:/srcdoc)
- Fuzz Origin with suffix/prefix tricks: target.application_.arbitrary.com (underscore, Chrome/Firefox), target.application}.arbitrary.com (Safari), example.com.{.attacker.com/
- Add callback= param to test JSONP fallback (bypasses CORS via <script>)
- Check for Vary: Origin absence to enable client-side cache poisoning
- Probe PNA preflight: Access-Control-Request-Private-Network / Access-Control-Allow-Private-Network
- Automated: Corsy, CORScanner, CorsMe, CorsOne, theftfuzzer, PortSwigger CORS bappstore


## Exploitation
- Reflected-Origin + ACAC:true: XHR withCredentials to victim endpoint, read responseText, exfil (location=/log?key=+responseText)
- null-origin whitelist: sandboxed iframe (sandbox=allow-scripts; src=data:text/html,<script>...</script>) issues credentialed XHR
- XSS on any whitelisted subdomain → pivot to CORS-read of provider.com
- Regex/special-char Origin bypass (underscores, braces, backticks, domain splitting)
- XSSI/JSONP: include endpoint via <script> with callback to read credentialed JSON cross-origin
- Server-side cache poisoning via Origin CRLF (IE/Edge 0x0d terminator) → inject Content-Type charset=UTF-7 → stored XSS
- Client-side cache poisoning: reflect malicious header (X-User-id: <svg onload=alert(1)>) without Vary:Origin, then navigate to cached response


## Escalation
- Network-location-as-auth: victim browser proxies attacker into IP-authenticated intranet apps (DNS-rebinding-like impact, simpler)
- DNS rebinding (TTL / cache flooding via service worker / multiple-A-record) to break SOP against internal/localhost services
- DNS rebinding over DoH works for Cloudflare/Google/OpenDNS resolvers; first-then-second flips in ~40-60s, multiple-answers <3s
- Beat provider rebind-protection: return 0.0.0.0 (routes to local on Linux/macOS) or CNAME to internal-only host (Firefox DoH falls back to OS resolver)
- Origin cache poisoning → stored XSS → account compromise


## Bypasses
- 0.0.0.0 to reach localhost on Linux/Mac (often not blocked as 'local')
- CNAME to localhost or to internal service (www.corporate.internal)
- Public IP of a local endpoint (router) sometimes granted when request originates from LAN
- Special-char domains: _ (Chrome/Firefox), } ` { (Safari), example.com.{.attacker.com
- Iframe + popup to bypass e.origin===window.origin checks
- CORS-escape / simple-cors-escape proxies (note: no victim creds sent)


## Payloads
```
Origin: https://attacker.com  → ACAO: https://attacker.com + ACAC: true
Origin: null  (via sandboxed iframe)
Origin: https://target.application_.arbitrary.com
Origin: https://target.application}.arbitrary.com (Safari)
https://example.com.{.attacker.com/ , .}.attacker.com/ , .`.attacker.com/
?callback=foo (JSONP)
Origin: z[0x0d]Content-Type: text/html; charset=UTF-7 (cache-poison XSS)
X-Custom-Header: <svg/onload=alert(1)> (client-side cache poison)
```


## Tools
- Corsy (s0md3v)
- CORScanner (chenjj)
- CorsMe (Shivangx01b)
- CorsOne (omranisecurity)
- theftfuzzer (lc)
- PortSwigger CORS bappstore plugins
- jsonp Burp plugin (kapytein)
- Singularity of Origin / DNSrebinder / rebind.it / lock.cmpxchg8b.com rebinder
- CORS-escape / simple-cors-escape


## Notes
- ACAO:* with ACAC:true is NOT honored by browsers — wildcard can't be combined with credentials; without ACAC:true, reflected Origin is usually low-impact
- CORS does not protect against CSRF (simple GET/POST sent directly), but can help
- PNA: use Private-Network header variants now, not Local-Network; Chrome PNA preflights on hold as of 2024-10-09, 0.0.0.0/8 treatment changed — re-test, don't assume
- Real protection: TLS on internal services, auth for data, validate Host header, PNA preflight


## Diagrams to review (not in text)
- `../images/image (284).png` — Advanced CORS exploitation diagram (regex/parser-discrepancy bypass); open to see which crafted-hostname shapes defeat validation while the browser treats attacker suffix as effective origin
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (284).png
- `../images/image (140).png` — AWS Route53 console showing a single A record with two IPs (one being 0.0.0.0) for DNS-rebinding; open to see the exact record config GoDaddy/Cloudflare reject but Route53 allows
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (140).png


## Related
- ssrf-server-side-request-forgery/README.md (DNS rebinding referenced from SSRF)
- ssrf-server-side-request-forgery/url-format-bypass.md
- xssi-cross-site-script-inclusion.md
- xss-cross-site-scripting/iframes-in-xss-and-csp.md
- PortSwigger URL Validation Bypass Cheat Sheet



## Added from completeness review (2026-12-03)
_Primitives the adversarial card-vs-raw review found worth surfacing (the full page is in `knowledge/raw/`):_

- PortSwigger cheat-sheet payload families beyond hostname-suffix tricks: RAW explicitly calls out (a) 'fake-relative absolute URLs' (browser-valid absolute URLs the app parses as relative) and (b) 'loopback/IP normalizations' (alt IPv4/IPv6 forms to defeat string blocks on localhost/127.0.0.1/metadata). CARD lists only underscore/brace/backtick/domain-splitting origin tricks. Add these two families to Bypasses/Payloads so a hunter fuzzing Origin doesn't stop at suffix shapes.

---

