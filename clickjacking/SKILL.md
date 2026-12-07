---
name: clickjacking
description: UI redress and framing attacks. Missing X-Frame-Options or frame-ancestors CSP lets an attacker overlay or transparently frame a sensitive action so the victim clicks it unknowingly — including drag-and-drop data theft, multi-step framing, OAuth-consent clickjacking, and XSS+clickjacking persistence chains. Triggers: state-changing pages that load in a cross-origin iframe with no framebusting. Use when a sensitive action can be framed cross-origin.
---

# clickjacking — consolidated hunting skill

> **Consolidated skill (card-built).** Folded from the methodology/cards/vuln library; card sources are cited inline. The cards directory under the engagement tree is left intact.

# ═══ Technique cards (folded from methodology/cards/vuln) ═══

_1 technique card folded into this skill:_

- `clickjacking.md`

## Cross-references (full text lives in the sibling skill)

- `browext-clickjacking.md` — primary home: `browser-extension` skill
- `browext-xss-example.md` — primary home: `browser-extension` skill
- `browser-extension-pentesting-methodology.md` — primary home: `browser-extension` skill
- `css-injection.md` — primary home: `xs-leaks` skill
- `iframe-traps.md` — primary home: `xss` skill
- `sensitive-information-exfiltration.md` — primary home: `misc` skill
- `steal-postmessage-modifying-iframe-location.md` — primary home: `postmessage` skill

## Cards

<!-- card:clickjacking.md -->
### ▸ Clickjacking
*source: `methodology/cards/vuln/clickjacking.md`*

# Clickjacking

`pentesting-web/clickjacking.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/clickjacking.md)

> Tricking a user into clicking invisible/disguised framed UI (and modern variants: double-click UI redress, SVG-filter cross-origin iframe distortion, sandboxed Basic-Auth modals, extension autofill redress) to perform sensitive actions.

## Fire when you see (fingerprints)
- Sensitive page (settings, payment, OAuth consent, account deletion) framable: missing/weak X-Frame-Options and CSP frame-ancestors on the actual HTTP response
- X-Frame-Options only in <meta> (ignored) or only on main page not sub-routes/error pages
- X-Frame-Options: ALLOW-FROM / ALLOWALL / invalid value (treated as no header)
- Enforced CSP with permissive frame-ancestors * overriding XFO; frame-ancestors only in Report-Only
- Form fields prepopulatable via query/GET parameters
- Single-click sensitive actions (OAuth permission accept) -> DoubleClickjacking target
- Framable endpoint rendering secrets (tokens/reset codes/API keys)
- Password-manager / browser-extension autofill dropdowns injected into page


## Detection
- For each sensitive page request WITH valid session, record every X-Frame-Options occurrence and frame-ancestors in CSP and CSP-Report-Only; ignore <meta>
- Apply header-combination rules (DENY/SAMEORIGIN in any value blocks; all-invalid = no header)
- Confirm by actually framing page from another origin in current Chrome & Firefox with basic payload - browser result is proof


## Exploitation
- Basic opacity:0.1 iframe + decoy 'Click me' div overlay
- Multistep payload (firstClick/secondClick divs)
- Prepopulate form via query params so victim only submits
- Drag&Drop to write attacker text into framed form (ondragstart setData)
- XSS+Clickjacking: prepopulate self-XSS form then trick submit -> executes XSS in victim context
- DoubleClickjacking: double-click, use mousedown->click gap to slip target control under pointer (bypasses XFO/frame-ancestors)
- Popup-based DoubleClickjacking (no iframe): same-origin popup moveTo() tracks cursor then redirect back to target
- SVG filter:url(#id) on cross-origin iframe -> feDisplacementMap/feComposite/feColorMatrix warp victim UI, distort secrets into CAPTCHA to coerce transcription, pixel-probe state machine reads UI state w/o JS
- Sandboxed iframe (allow-scripts, no allow-popups) navigated to 401 WWW-Authenticate -> browser Basic Auth modal for phishing
- Browser-extension DOM autofill clickjacking: occlude password-manager dropdown, coerce click to fill attacker inputs


## Escalation
- Single-click OAuth consent accept -> account/permission grant
- Distort framed secret into fake CAPTCHA -> victim transcribes token/reset code/API key into attacker input (pattern enforces real secret)
- Pixel-probe state machine gates overlay bitmaps -> walk victim through multi-step resets/approvals/destructive confirmations without touching DOM
- XSS-on-RP overlaying extension passkey dialog (Dashlane) -> UI-redress to account access


## Bypasses
- <meta> XFO/CSP ignored by browsers
- ALLOW-FROM/ALLOWALL/typo = header effectively absent
- frame-ancestors overrides XFO; permissive/wildcard-subdomain frame-ancestors defeats XFO: DENY
- Report-Only CSP blocks nothing and doesn't override XFO
- sandbox="allow-forms allow-scripts" without allow-top-navigation neutralizes frame-busting JS
- Sandbox popup restriction does not suppress browser Basic Auth modal
- Safari lacks feTile - use feFlood+feColorMatrix+feComposite spatial mattes


## Payloads
```
iframe{opacity:0.1;z-index:2}+div{z-index:1} with 'Click me' overlay
<iframe sandbox="allow-modals allow-popups allow-forms allow-same-origin allow-scripts" style="opacity:0.3" src=".../profile/"> + draggable div ondragstart setData('text/plain','attacker@gmail.com')
<iframe src="https://victim" style="filter:url(#captchaFilter)"> + <input pattern="^6c79...">
basic.src="https://httpbin.org/basic-auth/user/pass" inside sandbox="allow-scripts" iframe
frame-buster: if(top!==self){top.location=self.location}
defense: Content-Security-Policy: frame-ancestors 'self';
```


## Tools
- PortSwigger clickjacking docs/academy
- SVG filter primitives (feImage/feFlood/feOffset/feGaussianBlur/feDisplacementMap/feComposite/feColorMatrix/feTile/feMorphology/feTurbulence)


## Notes
- Mitigations that DON'T work: meta-tag policies, ALLOW-FROM, report-only CSP, per-page-only headers
- SVG-filter clickjacking (lyra.horse 2025) proves filter graph is Turing-complete (full adder) for reading UI state
- DoubleClickjacking PoC: paulosyibelo.com 2024; Dashlane passkey advisory Aug 2025


## Related
- iframe-traps.md
- browser-extension-pentesting-methodology/browext-clickjacking.md
- xss-cross-site-scripting/ (XSS+clickjacking)

---

