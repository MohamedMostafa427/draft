---
name: rate-limit-bypass
description: Rate-limit and anti-automation bypass. Defeating request throttling to brute-force OTPs, credentials, coupons, or reset tokens — via IP rotation/X-Forwarded-For spoofing, case/path/parameter variation, race windows, HTTP/2 multiplexing, and endpoint-twin discovery. Triggers: login, OTP, reset, or coupon endpoints protected only by per-IP or per-account counters. Use when removing the throttle unlocks brute force toward ATO or MFA bypass.
---

# rate-limit-bypass — consolidated hunting skill

> **Consolidated skill (card-built).** Folded from the methodology/cards/vuln library; card sources are cited inline. The cards directory under the engagement tree is left intact.

# ═══ Technique cards (folded from methodology/cards/vuln) ═══

_1 technique card folded into this skill:_

- `rate-limit-bypass.md`

## Cross-references (full text lives in the sibling skill)

- `application-layer-dos.md` — primary home: `dos` skill
- `business-logic-vulnerabilities.md` — primary home: `business-logic` skill
- `captcha-bypass.md` — primary home: `captcha-bypass` skill
- `phone-number-injections.md` — primary home: `phone-number-injection` skill

## Cards

<!-- card:rate-limit-bypass.md -->
### ▸ Rate Limit Bypass
*source: `methodology/cards/vuln/rate-limit-bypass.md`*

# Rate Limit Bypass

`pentesting-web/rate-limit-bypass.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/rate-limit-bypass.md)

> Techniques to defeat (or weaponize) throttling/lockout so an attacker can brute-force OTP/credentials/password-reset at scale or deny legitimate users access by forcing account lockout.

## Fire when you see (fingerprints)
- Protected auth/OTP/reset endpoints: /api/vX/sign-up, /login, /verify, /resetpwd, /api/v2/verify
- 429 Too Many Requests responses after N attempts
- Rate-limit response headers: X-RateLimit-Reset, X-RateLimit-Remaining
- Account lockout after 3-5 failed logins
- Anti-CSRF cookie+hidden form token pairs on login forms
- Bulk/batch endpoints: /v2/batch or request bodies accepting arrays of operation objects
- GraphQL endpoint (alias-based multiplexing)
- HTTP/2 enabled (multiplexed streams)
- WebSocket/gRPC variants of the same login/OTP operation
- App behind reverse proxy / CDN (Cloudflare PoP-sharded counters)


## Detection
- Compare endpoint path variants (/Sign-up, /SignUp, /api/v1/sign-up) to see if canonicalization happens after the limit decision
- Observe whether 200 is returned for a valid OTP even after 401s begin (limiter may keep evaluating the guess) — don't close Intruder too soon
- Check X-RateLimit-Reset to learn fixed-window boundary timing
- Test whether lockout is keyed to account, source IP, session, or client-controlled header by varying one at a time
- Probe whether limiter counts TCP connections vs HTTP/2 request streams
- Confirm real server-side limit vs client pipelining artifact before claiming a bypass


## Exploitation
- Endpoint/path variation and path confusion (limiter on /verify but not /api/v2/verify)
- Inject blank/control chars into code or params (%00 %0d%0a %0d %0a %09 %0c %20) to change the limiter key while app trims them
- Spoof client-IP headers (X-Forwarded-For, X-Originating-IP, X-Remote-IP/Addr, X-Client-IP, X-Host, X-Forwarded-Host, duplicate XFF) where a trusted proxy accepts them
- Rotate limiter-key headers: User-Agent, device IDs, cookies
- Rotate the matched anti-CSRF cookie+form-token pair (not cookie alone, which fails CSRF with 500)
- Add ignored query params (/resetpwd?someparam=1) to get a fresh quota per syntactically distinct request at an API gateway
- Re-login / issue a new session before each attempt batch to reset counters
- Split attempts across multiple accounts/sessions
- HTTP/2 multiplexing: many streams on one connection to collapse requests into one quota unit
- GraphQL aliases: invoke verify() many times under different response names in one HTTP request
- Batch/bulk endpoint: wrap many login attempts in one array body that bypasses per-legacy-endpoint limits
- Wrapper-dependent failure accounting (Zimbra: GraphQL path invokes shared auth handler without SOAP wrapper that marks auth.failed)
- Fixed-window boundary burst: send max burst just before X-RateLimit-Reset and again right after (~2x allowance)
- Upgrade to WebSocket/gRPC after handshake where edge inspects only the upgrade, not inner messages
- CDN PoP-sharded counters: one quota per data center via distributed egress nodes


## Escalation
- Brute-force OTP / 2FA code to account takeover (the $2,200 ATO)
- Credential/password brute-force at high speed via path-confusion + HTTP/2 multiplexing
- Weaponize lockout as DoS: lock any account by username (3-5 wrong passwords from another IP), keep re-locking seconds after admin unlock
- Username enumeration via lockout (only existing accounts lock)
- Shared proxy-IP login budget: exhaust limiter to block other accounts behind same reverse proxy


## Bypasses
- Canonicalization/routing performed after rate-limit decision
- Limiter keyed to client-controlled value (header/cookie/session)
- Limiter counts TCP connections not HTTP/2 streams
- Throttle counts HTTP requests not resolver invocations (GraphQL aliases)
- Limiter in front of legacy endpoints only (batch/bulk bypass)
- Shared auth handler where only one protocol wrapper marks failures
- Edge inspects WS upgrade but not inner messages (Cloudflare WAF)
- CDN counters not shared across PoPs


## Payloads
```
code=1234%0a  (trailing LF changes limiter key)
X-Forwarded-For: 127.0.0.1  (and duplicate/empty XFF pair)
h2load -n 100 -c 1 -m 100 -d post.json -H 'content-type: application/json' https://target/api/v2/verify
mutation { a: verify(code:"111111"){token} b: verify(code:"222222"){token} ... }
[{"path":"/login","method":"POST","body":{"user":"bob","pass":"123"}},{"path":"/login","method":"POST","body":{"user":"bob","pass":"456"}}]
seq -w 000000 000999 | websocat -n ws://target.tld/api/verify-ws
```


## Tools
- h2load (HTTP/2 multiplexing: -n 100 -c 1 -m 100)
- Turbo Intruder (BApp — HTTP/2, requestsPerConnection 100-1000, maxConcurrentConnections)
- Burp Intruder Pitchfork (rotate creds/session tokens following redirects)
- Burp IPRotate extension (proxy pool / AWS API Gateway source-IP rotation)
- fireprox (ustayready — AWS API Gateway source-IP rotation)
- hashtag-fuzz (Hashtag-AMIN — header randomisation, chunked wordlists, round-robin proxy)
- websocat (WebSocket flooding)
- grpcurl (gRPC streaming of Verify requests)


## Notes
- A valid OTP may still yield 200 even after rate-limit 401s begin — keep sending past the first 429.
- seq | xargs curl spawns separate processes and does NOT demonstrate a single multiplexed connection.
- One GraphQL response has a single HTTP status; inspect each alias's field/error entry individually.
- Use only tester-owned/authorized egress nodes — never unknown public/open proxies (credential capture, non-consenting routing).
- Account-lockout DoS is a finding when an unauthenticated attacker can block the owner for a long/unlimited time; privileged accounts are often exempt from lockout.


## Related
- phone-number-injections.md#otp-rate-limit-bypass
- ldap-injection.md#external-ldap-provisioning-and-lockout-boundaries
- business-logic-vulnerabilities.md#unrestricted-access-to-sensitive-business-flows
- GraphQL API vulnerabilities (PortSwigger)

---

