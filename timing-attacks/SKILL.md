---
name: timing-attacks
description: Server-side timing side channels. Measuring response-time differences to leak secrets or internal state: username/record existence, byte-by-byte comparison of tokens/HMACs, blind injection confirmation, and scoped SSRF/port-scan oracles. Triggers: non-constant-time comparisons, early-exit authentication checks, latency varying with input length or correctness. Use when the validity or existence of an input is observable only through response timing.
---

# timing-attacks — consolidated hunting skill

> **Consolidated skill (card-built).** Folded from the methodology/cards/vuln library; card sources are cited inline. The cards directory under the engagement tree is left intact.

# ═══ Technique cards (folded from methodology/cards/vuln) ═══

_1 technique card folded into this skill:_

- `timing-attacks.md`

## Cross-references (full text lives in the sibling skill)

- `event-loop-blocking---lazy-images.md` — primary home: `xs-leaks` skill
- `javascript-execution-xs-leak.md` — primary home: `xs-leaks` skill
- `performance.now---force-heavy-task.md` — primary home: `xs-leaks` skill
- `performance.now-example.md` — primary home: `xs-leaks` skill
- `race-condition.md` — primary home: `race-condition` skill
- `regular-expression-denial-of-service-redos.md` — primary home: `dos` skill
- `xs-search.md` — primary home: `xs-leaks` skill

## Cards

<!-- card:timing-attacks.md -->
### ▸ Timing Attacks (Server-Side Web Timing Oracles)
*source: `methodology/cards/vuln/timing-attacks.md`*

# Timing Attacks (Server-Side Web Timing Oracles)

`pentesting-web/timing-attacks.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/timing-attacks.md)

> Measuring consistent server-side response-time deltas between near-identical requests to reveal hidden parameters/headers/routes, blind injection parsing, and scoped SSRF/reverse-proxy mistakes — made practical by single-packet/synchronized-request techniques.

## Fire when you see (fingerprints)
- Two near-identical requests that differ in exactly one hypothesis (header present/absent, valid/invalid hostname, duplicated param, valid/invalid structured payload)
- Endpoints where errors/output are redacted but internal parsing may occur (blind JSON, blind server-side param pollution)
- Reverse proxy / URL-fetch feature that behaves identically externally but may do extra backend work for allowed destinations (scoped SSRF)
- Visible responses identical regardless of a hidden input
- Branches that trigger DNS lookup, cache miss, validation, logging, deserialization, or a backend fetch


## Detection
- Build a request pair differing in one hypothesis; send both on the SAME connection with the SAME release point to share the network path
- Alternate the order of the pair to avoid sticky-ordering/queue bias
- Repeat enough times; compare paired deltas / medians, not single measurements
- Tune the probe so one branch forces extra work (DNS, cache miss, parsing, validation, logging, deserialization, backend fetch)
- Hidden-surface: adding the right hidden input shifted timing ~5ms, enough to reveal invisible functionality (Param Miner)
- Create a slow path on demand rather than waiting for a naturally large delay
- SSRF: compare time for an allowed domain vs a disallowed domain; first request to a host slower (DNS resolution), second faster (DNS cache); invalid labels rejected faster = input-validation baseline vs real outbound resolution


## Exploitation
- Hidden attack surface discovery: detect existence of hidden parameters, headers, cookies, or routes even when the visible response is identical
- Server-side injection oracles: blind JSON injection (payload becoming valid/invalid JSON changes timing => something parses it); blind server-side parameter pollution via duplicated params, %26, %23, delimiter confusion => extra parsing/error-handling leaks via timing; injections without a direct sleep() primitive still take different code paths
- Reverse-proxy misconfig / scoped SSRF: allowed vs disallowed destination timing reveals an open proxy even when HTTP responses look identical


## Escalation
- Scoped open proxy -> find internal targets by replaying internal naming patterns; firewall bypass to restricted subdomains; hidden destination discovery for internal-only names; front-end rule bypass; front-end impersonation when proxy forwards X-Forwarded-For/X-Real-IP/deployment headers
- Combine proxy behavior with SSRF, HTTP Request Smuggling, and hidden-parameter discovery methodology
- Confirmed blind parsing -> move to parameter-pollution / specific injection exploitation


## Bypasses
- Front-end rule / firewall bypass by routing traffic to internal apps through a discovered scoped proxy
- Front-end impersonation via forwarded trusted headers (X-Forwarded-For, X-Real-IP)


## Payloads
```
Blind JSON: send a payload that becomes valid vs invalid JSON and compare response time
Blind server-side parameter pollution: duplicated parameters, %26, %23, delimiter-confusion payloads
Allowed-domain vs disallowed-domain request pair for scoped SSRF timing
Cache-busting token such as $randomplz in Turbo Intruder timing templates
```


## Tools
- Param Miner — timing-based hidden parameter/header discovery and proxy-oriented timing checks
- Turbo Intruder — timing templates that alternate order, repeat paired probes, support $randomplz cache-busting
- Burp Repeater 'Send group in parallel' — quick two-branch PoC
- PacketSprinter — UI around grouped parallel HTTP/2 requests, side-by-side synchronized response comparison


## Notes
- Single-packet (HTTP/2) / last-byte sync (HTTP/1.1) / HTTP/3 last-frame sync remove transport noise and isolate server-side deltas — see race-condition page
- Browser/proxy/DNS caches and rate limits can distort results — sometimes noise, sometimes the oracle itself
- You often detect the existence of extra server-side logic first and understand root cause afterwards
- This page is server-side oracles; for browser-side/cross-origin timing leaks see XS-Search/XS-Leaks


## Related
- race-condition.md#http-2-single-packet-attack-vs.-http-1.1-last-byte-synchronization
- xs-search/README.md
- parameter-pollution.md
- ssrf-server-side-request-forgery/README.md
- http-request-smuggling/README.md

---

