---
name: dos
description: Application- and protocol-layer denial of service through resource exhaustion rather than volumetric flooding. Covers unrestricted resource consumption (OWASP API4), ReDoS catastrophic backtracking, HTTP/2 CONTINUATION/MadeYouReset framing abuse, cache-poisoned DoS (CPDoS), and amplification via expensive endpoints. Triggers: regex on user input, unbounded pagination/batch limits, HTTP/2 endpoints, costly GraphQL queries. Use when a single cheap request can consume disproportionate CPU, memory, sockets, or worker threads.
---

# dos — consolidated hunting skill

> **Consolidated skill (card-built).** Folded from the methodology/cards/vuln library; card sources are cited inline. The cards directory under the engagement tree is left intact.

# ═══ Technique cards (folded from methodology/cards/vuln) ═══

This skill covers **non-volumetric denial of service** — making one cheap request force disproportionate CPU, memory, socket, worker-thread, or third-party-billing cost, proven by measuring resource growth rather than by taking the target down.

**Index (3 folded cards, grouped):**

*Application / resource-exhaustion layer*
- **Application-Layer DoS (Unrestricted Resource Consumption, API4:2023)** — unbounded page sizes/arrays, cost-amplifying paid endpoints (SMS/OTP/export), HashDoS, validate-before-auth reboot routes.
- **Regular Expression Denial of Service (ReDoS)** — attacker input drives backtracking regex into exponential/polynomial work; lookahead variant becomes a secret-exfil timing oracle.

*Protocol / framing layer*
- **HTTP/2 Protocol-Level DoS (CONTINUATION Flood, MadeYouReset)** — framing abuse that exhausts the front-end with no application bug; defeats client-RST-only Rapid Reset mitigations.

**Overlap & dedup:**
- **ReDoS ⊂ Application-Layer DoS.** ReDoS's own "Escalation" sinks into worker/event-loop exhaustion, and application-layer-dos.md lists it under Related. Treat **Application-Layer DoS as the primary/umbrella card** (resource-limit model, API4 checklist, severity floor) and **ReDoS as the supplementary deep-dive** for the regex-specific primitive and the exfil oracle. No text duplicated; they complement, not repeat.
- **HTTP/2 card is standalone** — framing-level, distinct detection (h2/h2c fingerprint, MadeYouReset checker) and distinct safety gate (DoS-in-scope, non-prod only). No meaningful overlap with the other two.

**Canonical:** No near-duplicate pair — each card owns a distinct primitive; none is redundant.

**Cross-refs (full text in sibling skills, not folded here):** cache-poisoning-to-dos → `cache-poison`; cookie-bomb → `cookie-security`; graphql DoS → `graphql`; prototype-pollution → `prototype-pollution`.

**Floor reminder:** every card tests to prove a *missing limit* — test account, off-peak, stop at the trend; run framing/HTTP-2 probes only when DoS is explicitly in scope.

## Cross-references (full text lives in the sibling skill)

- `cache-poisoning-to-dos.md` — primary home: `cache-poison` skill
- `cookie-bomb.md` — primary home: `cookie-security` skill
- `graphql.md` — primary home: `graphql` skill
- `prototype-pollution-to-rce.md` — primary home: `prototype-pollution` skill

## Cards

<!-- card:application-layer-dos.md -->
### ▸ Application-Layer DoS (Unrestricted Resource Consumption, API4:2023)
*source: `methodology/cards/vuln/application-layer-dos.md`*

# Application-Layer DoS (Unrestricted Resource Consumption, API4:2023)

`pentesting-web/application-layer-dos.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/application-layer-dos.md)

> Cheap requests that make the server do disproportionate work or trigger paid third-party actions - unbounded page sizes/arrays, cost-amplifying paid endpoints, HashDoS, and validation-before-auth reboot routes - proven by measuring growth, never by taking the target down.

## Fire when you see (fingerprints)
- Parameters controlling quantity returned/processed: limit, size, page_size, per_page, count, max, top, first, take, depth, from/to date ranges, ids=1,2,3..., JSON arrays
- Endpoints that cost money per call: SMS/email/phone OTP, verification, invitation, notification, biometric checks, paid 3rd-party APIs
- Export / 'download all as ZIP' / media endpoints that build or stream large files per request; user-controlled file sizes exceeding CDN cache limit
- Frameworks putting query/form/JSON keys into non-randomized hash tables (HashDoS); no parameter-count limit
- Firmware-update / device routes that reboot before checking auth or image validity
- GraphQL with aliases/batching/directives and no depth limit


## Detection
- Safe method: record normal response time & size for one request; increase ONE value stepwise (10,100,1000,10000) recording time/size; if both grow with the value and no cap appears, record the tested range (suggests missing/too-high cap, not proof none exists). A few sequential measurements only - do NOT send largest values in parallel
- Paid actions: use a number/email you own, observe only a small number of calls, report observed behavior without claiming unlimited rate
- HashDoS presence check: send 1,000 then 20,000 ordinary non-colliding params (a1=1&a2=1...) and see if the server rejects/truncates - acceptance of unlimited params warrants parser/hash-table review
- Firmware reboot route (authorized recoverable lab only): send one update request without a session and confirm device availability/reboot despite invalid image - confirm reboot, not the HTML success response


## Exploitation
- Unbounded page size/range/array: GET /api/v1/orders?page=1&per_page=100000 ; reports?from=1970-01-01&to=2100-01-01 ; POST ids:[1..50000]
- Per-request paid actions: forgot-password calling an SMS provider at ~$0.05/msg -> tens of thousands of calls = thousands of dollars in minutes
- Large objects from origin: a cached download grown past the cache limit (e.g. 15GB->18GB) forces every client to pull from cloud storage, bill jumps ~$13 -> ~$8k/month
- HashDoS: send many keys with the same hash so each insert is slow and one large POST burns CPU
- Firmware-update DoS: POST /firmwareUpgrade_service/Demo multipart in 'firmware' field without a session starts a reboot before validating image/auth


## Escalation
- Service slowdown / outage trend (reported via extrapolation, not actual outage)
- Large financial bill (cost amplification / paid-action abuse)
- Repeated firmware requests prolong outage (unnecessary for validation)


## Bypasses
- To bypass an existing rate limit on paid-action endpoints, see rate-limit-bypass.md
- Firmware reboot route bypasses the normal authenticated RPC flow via a separate unauthenticated route


## Payloads
```
GET /api/v1/orders?page=1&per_page=100000 HTTP/1.1
GET /api/v1/reports?from=1970-01-01&to=2100-01-01 HTTP/1.1
POST /api/v1/users/lookup {"ids":[1,2,3, ... 50000]}
a1=1&a2=1&...&a20000=1 (HashDoS / param-count probe)
POST /firmwareUpgrade_service/Demo (multipart firmware field, no session)
```


## Notes
- Goal is to prove a limit is MISSING, not to take the target down - test account, off-peak, stop as soon as the trend is clear; availability impact is a floor breach
- OWASP API4:2023 required limits: records per page, string max length, array max element count, third-party spending limit
- HashDoS fixes (CERT VU#903934): randomized hash functions, param-count limits (Tomcat 7.0.23/6.0.35 default 10,000; PHP max_input_vars), CPU-time/POST-size caps
- Firmware fix checks cookies/session before entering update handler; confirm device availability not the HTML success response


## Related
- regular-expression-denial-of-service-redos.md (ReDoS)
- graphql.md#dos-in-graphql
- xxe-xee-xml-external-entity.md#dos (billion laughs)
- special-http-headers.md#request-body-content-encoding-abuse
- file-upload (pixel floods / archive uploads)
- saml-attacks (XML-signature DoS)
- cache-deception/cache-poisoning-to-dos.md
- hacking-with-cookies/cookie-bomb.md
- websocket-attacks.md (malformed frame DoS)
- nginx.md HTTP/2 Rapid Reset (CVE-2023-44487)
- rate-limit-bypass.md (account-lockout DoS)
- business-logic-vulnerabilities.md (sensitive business flows)

---

<!-- card:http2-protocol-dos.md -->
### ▸ HTTP/2 Protocol-Level DoS (CONTINUATION Flood, MadeYouReset)
*source: `methodology/cards/vuln/http2-protocol-dos.md`*

# HTTP/2 Protocol-Level DoS (CONTINUATION Flood, MadeYouReset)

`pentesting-web/http2-protocol-dos.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/http2-protocol-dos.md)

> Framing-level HTTP/2 DoS: CONTINUATION frames that never set END_HEADERS exhaust CPU/memory, and MadeYouReset tricks the server into sending RST_STREAM to keep unbounded requests in flight - no application bug needed.

## Fire when you see (fingerprints)
- Target speaks HTTP/2: ALPN h2 over TLS, or h2c with prior knowledge on cleartext ports
- curl -sI --http2 https://target -o /dev/null -w '%{http_version}' prints 2
- Front-end reverse proxy / load balancer / app server identified via Server / Via headers and error pages
- Requests never completing / not appearing in access log


## Detection
- Confirm h2/h2c; identify front-end product+version (version evidence vs vendor advisories may suffice without attack traffic)
- Bounded CONTINUATION probe: one HEADERS without END_HEADERS then a small fixed number of CONTINUATION frames, increase count gradually (a server waiting for the rest of the header block for a few frames is normal)
- MadeYouReset tool checker mode: opens one connection per primitive, sends N streams, waits for resets; primitive passes if every stream gets a response and no GOAWAY
- Read reaction: GOAWAY (ideally with ENHANCE_YOUR_CALM code 0x0b) or closed connection may indicate enforced limits; a small accepted burst without GOAWAY is NOT proof


## Exploitation
- CONTINUATION Flood: open request, keep sending CONTINUATION frames that never set END_HEADERS -> server HPACK-decodes/buffers an endless header block
- Impact: CPU exhaustion (HPACK decode of Huffman headers even if discarded), OOM (decoded headers appended to list without limit), or crashes (race on connection close mid-header-block)
- MadeYouReset: send valid request (HEADERS+END_STREAM) then a frame illegal for that stream forcing a server stream error; reset stream no longer counts toward SETTINGS_MAX_CONCURRENT_STREAMS while backend keeps processing


## Escalation
- Single connection can exhaust CPU/memory or crash the front-end process
- Correlate checker result with affected-version evidence and controlled performance measurement against an unaffected baseline before reporting


## Bypasses
- MadeYouReset defeats Rapid Reset mitigations that only count client-sent RST_STREAM frames (these resets are server-sent)
- CONTINUATION flood leaves no access-log entry since the request never completes; often a single TCP connection crashes the server
- Rapid Reset controls alone do not establish whether CONTINUATION flood or MadeYouReset are mitigated


## Payloads
```
WINDOW_UPDATE with 0 increment -> PROTOCOL_ERROR
WINDOW_UPDATE growing window above 2^31-1 -> FLOW_CONTROL_ERROR
PRIORITY with length != 5 -> FRAME_SIZE_ERROR
PRIORITY making stream depend on itself -> PROTOCOL_ERROR
HEADERS or DATA after END_STREAM (half-closed remote) -> STREAM_CLOSED
./MadeYouReset -mode=checker -url=https://target -client-type=all -requests=10 -batch-size=1 -verbose
python3 cont_probe.py <host> <port> <frames> [h2c]  (hyperframe + hpack bounded probe)
```


## Tools
- MadeYouReset (github.com/galbarnahum/MadeYouReset)
- hyperframe + hpack (Python probe)
- curl
- smuggler.py / h2csmuggler (related framing abuses)


## Notes
- DoS tests - run only when DoS testing is explicitly in scope, against a non-prod replica, very small volumes
- CERT VU#421644 (CONTINUATION), CERT VU#767506 (MadeYouReset); CERT/CC recommends limiting rate of server-sent RST_STREAM and closing abusive connections with GOAWAY + ENHANCE_YOUR_CALM
- Rapid Reset / CVE-2023-44487 and nginx settings covered on the nginx page, not here


## Related
- nginx.md (http2 rapid reset resilience CVE-2023-44487)
- request-smuggling-in-http-2-downgrades.md
- h2c-smuggling.md

---

<!-- card:regular-expression-denial-of-service-redos.md -->
### ▸ Regular Expression Denial of Service (ReDoS)
*source: `methodology/cards/vuln/regular-expression-denial-of-service-redos.md`*

# Regular Expression Denial of Service (ReDoS)

`pentesting-web/regular-expression-denial-of-service-redos.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/regular-expression-denial-of-service-redos.md)

> Attacker-controlled input drives a backtracking regex engine into exponential/polynomial work, hanging a worker thread or event loop; a lookahead variant turns match time into a secret-exfiltration oracle.

## Fire when you see (fingerprints)
- Input reaches a server-side regex validator/sanitizer (email, URL, username, phone, markup validators)
- Backtracking engine in use: JavaScript RegExp (browser/Node), Python re, Java java.util.regex, PCRE
- Endpoint latency grows super-linearly as input length doubles
- Application exposes user-controlled regex patterns (stored rules, filter rules, search-with-regex)
- Blind regex injection: user-supplied substring compiled into a server regex evaluated against a secret


## Detection
- Send input strings of doubling length (2^k chars) with a failing tail char and chart latency; exponential/polynomial growth = viable ReDoS
- Python timing harness: re.compile(r'(\w*_)\w*$') against 'v'+'_'*n+'!' for increasing n
- JS timing harness check_time_regexp(regexp,text) wrapping new RegExp(regexp).test(text) with getTime() deltas
- Look for evil-regex shapes in source: repeated group containing another repetition, or overlapping alternatives
- When you control the pattern, ReDoS is usually trivial; when only input, hunt endpoints using complex validators


## Exploitation
- Catastrophic backtracking DoS: optional prefix into vulnerable subpattern + long ambiguous run (many a/_/space) + final char that forces overall failure so engine backtracks all paths
- String exfiltration oracle via blind regex injection: lookahead gates the catastrophic portion so it only runs slow when a guessed secret prefix matches, revealing the secret one char at a time via response time
- Control-both-input-and-regex DoS when app lets user supply the pattern


## Escalation
- Single slow request -> sustained worker/event-loop exhaustion (application-layer DoS)
- Blind regex injection -> full secret/flag recovery character-by-character via timing oracle


## Bypasses
- RE2/RE2J/RE2JS and the Rust regex crate avoid catastrophic backtracking (finite-automata, worst-case linear) — these neutralize the backtracking primitive, though huge inputs/patterns/captures can still exhaust resources


## Payloads
```
Evil regexes: (a+)+ | ([a-zA-Z]+)* | (a|aa)+ | (a|a?)+ | (.*a){x} for x>10 — all vulnerable to input aaaaaaaaaaaaaaaaaaaaaaaa!
(a+)+$ vs "a"*N + "!"
\w*_*\w*$ vs "v" + "_"*N + "!"
JS eternal/generic: (a|a?)+$ , (\w*)+$ , (a*)+$ , (.*a){100}$ , ([a-zA-Z]+)*$ , (a+)*$ against aaaaaaaaaaaaaaaaaaaaaaaaaa!
Exfil oracle: ^(?=<flag>)((.*)*)*salt$ (e.g. ^(?=HTB{sOmE_fl)((.*)*)*salt$)
Exfil oracle: <flag>(((((((.*)*)*)*)*)*)*)!
Exfil oracle: ^(?=${flag_prefix}).*.*.*.*.*.*.*.*!!!!$
```


## Tools
- regexploit / regexploit-py / regexploit-js (Doyensec) — detect vulnerable regexes and auto-generate evil inputs
- Devina ReDoS checker (interactive)
- vuln-regex-detector (davisjam) — extract regexes from a project, detect, validate PoCs in target language
- redos-detector (tjenkinson) — JS CLI/library reasoning about backtracking safety


## Notes
- Engines designed ReDoS-resilient by construction (RE2 family, Rust regex) remove the DoS primitive for supported syntax
- When you only control input, generate doubling-length strings and track latency — exponential growth strongly indicates ReDoS


## Related
- Application-Layer DoS (application-layer-dos.md)
- Blind regex injection (PortSwigger Daily Swig)

---

