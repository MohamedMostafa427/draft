---
name: business-logic
description: Hunting skill for business logic vulnerabilities. Built from 12 public bug bounty reports. Covers coupon-race-stacking (Instacart, Stripe, Reverb), negative-quantity-in-cart price tampering (Upserve, Eternal/Zomato), decimal/fraction price-field overflow (Shipt), client-side checkout amount trust on PayPal redirect (WordPress.org), price-per-unit mass-assignment (Krisp), and archived-price swap / cart-TOCTOU (Stripe). Use when hunting business logic — heavy emphasis on financial-impact-demonstrated cases.
---

# business-logic — consolidated hunting skill

> **Consolidated skill.** Collected into one place from: `hunt-business-logic`, `bug-bounty §Business Logic`.
> Original `hunt-*`/`*-hunter-agent` skills moved to `~/.claude/skills/.trash/`; the `bug-bounty`/`bb-local-toolkit`/`sec-88` mega-skills were mined but left intact.

# ═══ Part 1 — Deep hunting skill (from business-logic) ═══

## Crown Jewel Targets

Business logic vulnerabilities pay highest in platforms where financial transactions, identity verification, and access controls intersect with real-world consequences. The richest targets are:

- **E-commerce & payment platforms** (Valve/Steam, Shopify) — payment flow manipulation, free goods, price tampering
- **Marketplace & gig economy apps** (Airbnb, Uber) — identity/verification bypass enabling fraud or unsafe interactions
- **SaaS with tiered access** (Mozilla Monitor) — bypassing verification to unlock monitoring features without entitlement
- **High-traffic consumer apps** (Snapchat, Yelp) — rate-limit bypass enabling spam, enumeration, or abuse at scale

Asset types that pay: checkout flows, subscription endpoints, callback/verification systems, webhook handlers, employee/internal portals exposed to the internet, and any endpoint that trusts client-supplied data to make authorization decisions.

---

## Attack Surface Signals

**URL patterns to watch:**
- `/checkout`, `/order`, `/subscribe`, `/payment`, `/verify`, `/confirm`, `/callback`
- `/internal`, `/employee`, `/summit`, `/staff`, `/admin` — internal pages accidentally public
- `/api/v*/payment`, `/api/v*/notify`, `/webhook` — payment provider callbacks
- Endpoints accepting `X-Forwarded-For`, `X-Real-IP`, `CF-Connecting-IP` headers

**Response/header signals:**
- `Set-Cookie` with unvalidated session state tied to cart or order data
- Payment provider names in responses: `Smart2Pay`, `Stripe`, `PayPal`, `Braintree`
- Redirect chains through third-party payment pages (in-flight data opportunity)
- `200 OK` on subscription/verification endpoints with no CAPTCHA or token

**JS patterns:**
- Hardcoded internal URLs in frontend bundles (`/employee/`, `/staff/`, `/internal/`)
- Client-side price calculation before server submission
- Verification logic that only checks on the frontend (`if (verified) { ... }`)
- `fetch('/api/subscribe', { method: 'POST', body: ... })` with no anti-CSRF token or rate-limit token

**Tech stack signals:**
- Shopify storefronts with draft/unpublished channel pages
- Apps using IP-based rate limiting without session/account binding
- Payment webhooks with no HMAC signature validation
- SMS/phone callback flows that don't verify ownership before enabling features

---

## Step-by-Step Hunting Methodology

1. **Map all authentication boundaries.** Spider the target. Identify pages/endpoints that serve authenticated content (employee portals, premium features, order pages) and test each unauthenticated. Look for internal pages indexed in JS bundles or linked from robots.txt/sitemap.xml.

2. **Identify every verification flow.** Enumerate: email verification, phone/SMS verification, payment verification, CAPTCHA, age gates. For each, test: what happens if you skip the verification step entirely? What happens if you replay a valid token on a different account?

3. **Test rate-limiting controls on every form.** For every POST endpoint (subscribe, login, OTP, search), send 50+ rapid requests. Vary: remove cookies, rotate `X-Forwarded-For` / `X-Real-IP` headers, change `User-Agent`. Check if the server uses IP from headers rather than connection IP.

4. **Intercept and tamper with payment flows.** Use Burp Suite to intercept every request between your browser, the application, and the payment provider. Identify where price, currency, order ID, or status fields are set. Attempt to modify amounts to $0.01 or currency to a low-value currency. Look for POST-back/webhook endpoints that accept payment confirmation — test if they validate HMAC/signature.

5. **Test phone/callback number verification.** Whenever a platform accepts a callback number, test: can you set it to a number you don't own? Does the platform call/text that number and grant trust based solely on submission? Try setting it to a victim's number.

6. **Check for unprotected employee/internal surfaces.** Search Shodan, GitHub, JS bundles, and Wayback Machine for internal subdomain/path references. Test access without authentication. Check if these surfaces allow order placement, data access, or privilege escalation.

7. **Validate business impact.** For each finding, determine: does this result in financial loss, unauthorized access, or data exposure? Document the end-to-end chain.

---

## Payload & Detection Patterns

**Rate limit bypass via header rotation:**
```bash
# Rotate X-Forwarded-For to bypass IP rate limiting
for i in $(seq 1 100); do
  curl -s -X POST https://target.com/api/subscribe \
    -H "X-Forwarded-For: 10.0.0.$i" \
    -H "X-Real-IP: 10.0.0.$i" \
    -H "Content-Type: application/json" \
    -d '{"email":"victim+'"$i"'@example.com"}' \
    -o /dev/null -w "%{http_code}\n"
done
```

**Payment tampering — modify in-flight price:**
```http
POST /payment/initiate HTTP/1.1
Host: target.com

amount=0.01&currency=USD&order_id=12345&product_id=99
```
```bash
# Look for unvalidated webhook endpoints
curl -X POST https://target.com/payment/callback \
  -H "Content-Type: application/json" \
  -d '{"status":"success","amount":"0.01","order_id":"12345","transaction_id":"fake-txn"}'
```

**Unauthenticated internal page discovery:**
```bash
# Check robots.txt and sitemap for internal paths
curl -s https://target.com/robots.txt | grep -iE "(disallow|allow)" 
curl -s https://target.com/sitemap.xml | grep -iE "(employee|internal|staff|summit|admin)"

# Grep JS bundles for internal paths
curl -s https://target.com/assets/app.js | grep -oE '"/[a-zA-Z0-9/_-]{3,50}"' | sort -u
```

**Email verification bypass:**
```bash
# Access monitoring/protected features directly without completing verification
curl -s https://monitor.target.com/dashboard \
  -H "Cookie: session=<your_session>" \
  # Try skipping directly to the post-verification endpoint
  
# Replay verification token on different account
curl -X POST https://target.com/verify \
  -d 'token=VALID_TOKEN_FROM_ACCOUNT_A&email=account_b@example.com'
```

**Grep patterns for client-side logic issues:**
```bash
# Find price calculations in JS
grep -iE "(price|amount|total|cost)\s*[=*+]" app.js

# Find internal URLs in JS bundles
grep -oE '"/(employee|internal|staff|admin|summit)[^"]*"' *.js

# Find unvalidated IP header usage in server code
grep -iE "x-forwarded-for|x-real-ip|cf-connecting-ip" src/ -r
```

---

## Common Root Causes

1. **Server trusts client-supplied data for financial decisions.** Developers offload price calculation to the frontend or pass amount fields through forms/URLs without re-validating on the server against a canonical source (the product database).

2. **Verification is enforced only in the UI, not the API.** Frontend hides features behind a verification gate, but the backend API endpoints are fully functional without a verified status — any authenticated request succeeds.

3. **IP-based rate limiting reads from spoofable headers.** Developers implement rate limits using `request.headers['X-Forwarded-For']` instead of the actual connection IP, allowing trivial bypass by header manipulation.

4. **Payment webhooks lack signature validation.** Developers implement "success" webhooks without verifying the HMAC signature provided by the payment provider, allowing anyone to POST a fake success notification.

5. **Internal/employee pages aren't access-controlled.** Internal tools are deployed to production domains without authentication middleware, either because developers assume obscurity (unlisted URL) or forgot to apply auth to a new route.

6. **Phone/callback verification is advisory, not enforced.** Systems accept a phone number and grant trust to whoever submitted it, without confirming the submitter owns or controls that number.

7. **Draft/channel-specific storefronts inherit full order functionality.** Platforms like Shopify allow creating storefronts for specific channels (employee events) that are unlisted but still fully functional for order placement if the URL is known.

---

## Bypass Techniques

| Defense | Bypass |
|---|---|
| IP-based rate limiting | Rotate `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`, `CF-Connecting-IP` headers per request |
| CAPTCHA on subscription forms | Use header-based bypass first; if CAPTCHA is only on the web form, call the underlying API endpoint directly |
| Email verification gate | Access the post-verification API endpoint directly; replay valid tokens; check if `verified=true` is a client-set cookie/param |
| Payment amount server validation | Modify currency to a lower-value currency; test with $0.00 or negative amounts; manipulate order IDs to reference different products |
| Webhook HMAC validation | Test with no signature header; test with empty signature; test replay of a previously captured valid webhook with modified payload |
| Auth on internal pages | Try unauthenticated; try with a low-privilege account; try path traversal variants (`/employee/../employee/`) |
| Phone verification (OTP sent) | Submit someone else's number without OTP validation; check if the system grants trust on submission vs. OTP confirmation |

---

## Gate 0 Validation

Before writing any report, answer all three:

1. **What can the attacker DO right now?**
   Be specific: "An unauthenticated user can place an order for physical goods at $0 cost" or "An attacker can bypass email verification and monitor any email address without owning it" or "An attacker can send unlimited subscription emails to any address." Vague impact = reject.

2. **What does the victim LOSE?**
   Identify a concrete, attributable loss: financial loss (free goods, fraudulent payments), privacy loss (phone number spoofed, unauthorized monitoring), service abuse (spam campaigns via rate-limit bypass), or security degradation (unverified identity trusted for sensitive actions). If the loss is purely theoretical, re-evaluate severity.

3. **Can it be reproduced in 10 minutes from scratch?**
   Create a fresh account (or use no account). Follow your documented steps. Achieve the impact. If you can't reliably reproduce it end-to-end in under 10 minutes with the steps you've written, your methodology is incomplete — refine before submitting.

---

## Real Impact Examples

**Scenario 1 — Free Physical Goods via Exposed Internal Storefront (Shopify-style)**
An employee summit page was deployed to a public Shopify storefront as a private channel for distributing free books to staff. The URL was discoverable via JS bundle analysis or link sharing. An anonymous user who navigated to the URL could browse and complete a checkout with no authentication required, receiving physical merchandise shipped at the company's expense. Impact: direct financial loss per order, potential for bulk ordering if not caught quickly.

**Scenario 2 — Payment Manipulation via In-Flight Tampering (Valve/Steam-style)**
A payment flow passed order amount and currency through client-controlled parameters before redirecting to a third-party payment provider (Smart2Pay). By intercepting the redirect with Burp Suite and modifying the amount field, an attacker could complete a real payment for $0.01 while the application's webhook — lacking HMAC validation — accepted the provider's confirmation and credited the full item/service to the account. Impact: critical financial loss; attacker receives full value goods/services for near-zero cost, infinitely repeatable.

**Scenario 3 — Email Verification Bypass for Unauthorized Monitoring (Mozilla-style)**
A breach-monitoring service required email verification before enabling monitoring alerts for an address. The verification check was enforced in the UI flow but the underlying API accepted monitoring setup requests for any address using a valid session — skipping the verification step entirely. An attacker could set up monitoring for email addresses they don't own, receiving breach notification data (potentially including credential exposure status) for victim accounts. Impact: privacy violation; attacker gains intelligence on whether a target's email was in a breach without the target's knowledge or consent.

---

## Disclosed Report Citations (Backfill +5 — 2016-2023)

The following real, verified bug-bounty / coordinated-disclosure cases extend this skill. All five share a measurable financial-impact angle (actual $ loss demonstrated or quantifiable platform-wide exposure).

8. **Stripe — Fee discount race redemption** ([H1 #1849626](https://hackerone.com/reports/1849626))
    - Subclass: coupon/discount race-multi-redemption + financial primitive
    - Payload: Stripe Support applied a one-time $20,000 fee-credit. Researcher captured the "accept-discount" POST and replayed it 30× in parallel via Burp Turbo Intruder, each acceptance crediting the account anew
    - Root cause: idempotency missing on discount-acceptance endpoint; no unique constraint on (account_id, discount_id)
    - Year: 2023 — **$5,000**, $600,000 of fee-free transactions accrued before fix (~$18,000 real Stripe loss at 3% take rate)

9. **Reverb.com — Gift-card race multi-redemption** ([H1 #759247](https://hackerone.com/reports/759247))
    - Subclass: gift-card / store-credit race-redemption
    - Payload: single valid gift card, parallel-POST to `/redeem` from 10 sockets via Turbo Intruder. Balance credits N× the face value
    - Root cause: no row-level lock on gift_card table; balance debit and credit live in separate transactions
    - Year: 2019 — **$1,500**

10. **Upserve / OLO — Negative-quantity price manipulation** ([H1 #364843](https://hackerone.com/reports/364843))
    - Subclass: negative-quantity-in-cart price tampering
    - Payload: `POST /api/order {"items":[{"id":1,"qty":1,"price":50},{"id":2,"qty":-3,"price":50}]}` — order total computes to `-$100`, floors to ~$0 at payment capture, food still fulfills
    - Root cause: server multiplies `qty * price` with no `qty >= 1` guard
    - Year: 2018 — textbook citation for the subclass (acknowledged-only program)

11. **Krisp — Pay-less-per-seat via PUT tampering** ([H1 #1446090](https://hackerone.com/reports/1446090))
    - Subclass: price-per-unit mass-assignment / quantity-discount manipulation
    - Payload: `PUT /v2/seats` body includes a server-trusted `price` field. Set `price=1` instead of $60. Subscription updates, billing engine charges $1/seat for 100 seats
    - Root cause: server reads price from request body instead of looking it up by plan_id; classic mass-assignment
    - Year: 2021 — Stripe-billed SaaS pricing exposure

12. **Stripe — Pay using archived price via mid-flow swap** ([H1 #1328278](https://hackerone.com/reports/1328278))
    - Subclass: cart-state TOCTOU / cancel-then-deliver (price-version race at checkout)
    - Payload: merchant archives an old price (e.g., $5 instead of new $50). Buyer starts checkout via the new payment-link, then mid-flow swaps `price_id` back to the archived one. Stripe charges $5; subscription provisions at the new tier
    - Root cause: payment-link validates "is active", price object validates "exists" — but the join "price.active AND price ∈ link.allowed_prices" is missing
    - Year: 2021 — Stripe Medium (per-subscription recurring loss)

---

## Related Skills & Chains

- **`race-condition`** — Every uniqueness/quota check in a logic flow is a race candidate. Chain primitive: Business logic (coupon/credit/promotion) + race condition → coupon redeemed N times in a single TCP packet via Turbo Intruder.
- **`idor`** — Logic flows that trust a client-supplied identifier (order_id, tenant_id, beneficiary_id) overlap directly with IDOR. Chain primitive: business-logic step-skip + IDOR on beneficiary_id → transfer funds from victim account.
- **`api-misconfig`** — Step-skip and verification-bypass often live next to mass-assignment fields. Chain primitive: business-logic email-verify skip + API mass assignment (`verified:true, role:admin`) → ATO without email control.
- **`ato`** — Logic bugs in password reset, email change, and recovery flows are core ATO paths. Chain primitive: business logic (email change accepts without re-auth) + `ato` Path 2 → silent victim email swap → password reset to attacker mailbox.
- **`security-arsenal`** — Load the Business-Logic Probe Checklist (negative quantity, decimal overflow, currency swap, step-skip via direct URL nav, state-machine reverse) and the Always-Rejected list to avoid filing self-inflicted bugs.
- **`triage-validation`** — Apply the 7-Question Gate (especially Q4 "Is this exploitable by an outside attacker without unrealistic preconditions?"): logic bugs need a concrete dollar/PII/state impact, not just "the flow looks weird".

---

# ═══ Part 2 — Field notes (from bug-bounty) ═══

## Business Logic
- [ ] Negative quantities in cart
- [ ] Price parameter tampering
- [ ] Workflow skip (e.g., pay without checkout)
- [ ] Role escalation via registration fields
- [ ] Privilege persistence after downgrade

---

## Related sec-88 references (left in place, not dismantled)

- `~/.claude/skills/sec-88/references/features-abuse.md`


# ═══ Technique cards (folded from methodology/cards/vuln) ═══

_2 technique cards folded into this skill:_

- `business-logic-vulnerabilities.md`
- `bypass-payment-process.md`

## Cross-references (full text lives in the sibling skill)

- `integer-overflow.md` — primary home: `memory-corruption` skill
- `mass-assignment-cwe-915.md` — primary home: `api-misconfig` skill
- `race-condition.md` — primary home: `race-condition` skill
- `webhook-security.md` — primary home: `webhook-security` skill

## Cards

<!-- card:business-logic-vulnerabilities.md -->
### ▸ Business Logic Vulnerabilities
*source: `methodology/cards/vuln/business-logic-vulnerabilities.md`*

# Business Logic Vulnerabilities

`pentesting-web/business-logic-vulnerabilities.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/business-logic-vulnerabilities.md)

> Flaws in application rules rather than input parsing — well-formed requests still yield unintended outcomes; this page focuses on OWASP API6:2023 unrestricted automation of sensitive business flows (scalping, mass holds, referral farming).

## Fire when you see (fingerprints)
- High-value flows automatable at scale: purchase/checkout of limited stock, seat/slot reservations, referral-credit redemption, comment posting
- Flows that reward each new account (referral/signup credit)
- Machine-facing APIs (mobile, developer, B2B) that may lack the main UI's protections
- Reservations/holds that lock inventory without payment


## Detection
- Script the flow with a tester account (add limited item to cart + checkout, create reservation, redeem referral) to prove automation is possible without running abuse at scale
- Check for controls OWASP expects: device fingerprinting refusing headless clients, human detection (captcha/biometric), non-human timing detection (add-to-cart + purchase within 1 second), Tor/known-proxy blocking
- Check whether new rewarded identities are trivial to create (no pre-credit verification, unlimited email aliases)
- For holds: measure how long a hold lasts unpaid, whether it is released, and how many holds one identity can create
- Test machine-facing APIs (mobile/developer/B2B) separately — often less protected


## Exploitation
- Automate a legitimate but value-bearing flow across many identities/IPs: buy whole stock to resell (scalping); book ~90% of flight seats with no cancellation fee then cancel to force price drop; script registrations to farm referral credit; spam comment flow; reserve all time slots


## Escalation
- Demonstrated automation -> report concrete business impact (e.g. 'one script can hold all seats of a flight') with a small-scale demonstration


## Bypasses
- Running purchase code from many IPs/locations defeats per-IP rate limits (distinct from rate-limit-bypass)


## Notes
- This is OWASP API6:2023, distinct from rate limiting — the action is legitimate; the abuse is unthrottled automation at scale
- Prove automation is possible but do NOT run the abuse at full scale (floor: no business/availability harm)


## Related
- pentesting-web/bypass-payment-process.md
- pentesting-web/race-condition.md
- pentesting-web/mass-assignment-cwe-915.md
- pentesting-web/403-and-401-bypasses.md
- pentesting-web/idor.md
- pentesting-web/registration-vulnerabilities.md
- pentesting-web/reset-password.md
- pentesting-web/2fa-bypass.md
- pentesting-web/rate-limit-bypass.md
- pentesting-web/webhook-security.md
- pentesting-web/application-layer-dos.md

---

<!-- card:bypass-payment-process.md -->
### ▸ Bypass Payment Process
*source: `methodology/cards/vuln/bypass-payment-process.md`*

# Bypass Payment Process

`pentesting-web/bypass-payment-process.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/bypass-payment-process.md)

> Business-logic attacks against checkout/payment flows — tampering amounts, abusing stale pricing state, approval-vs-capture confusion, numeric edge cases, and forged webhooks — to obtain goods for less or nothing.

## Fire when you see (fingerprints)
- Checkout/payment flow with parameters named Success, Referrer, Callback, status, amount, currency, quantity, productId, discount, shipping
- Payment-provider redirect URLs of shape example.com/payment/MD5HASH or carrying hash=/sign=/checksum=
- Stripe integration (checkout.session.completed event, payment_status, PaymentIntent requires_capture, amount_received)
- PayPal integration (CHECKOUT.ORDER.APPROVED, PAYMENT.CAPTURE.PENDING vs PAYMENT.CAPTURE.COMPLETED)
- Server-to-server webhook/callback endpoint that marks orders paid
- Cart that exposes cart revision, quote ID, promotion ID, or checkout-session ID
- Cookies storing payment status or paid/unpaid flags


## Detection
- Map the full transaction state machine: cart -> checkout session -> provider redirect -> webhook/callback -> fulfillment -> refund -> cancellation; intercept every request in an owned test account
- Test checkout as a SEQUENCE of state transitions, not isolated requests: create valid pricing state, mutate cart via an accepted action, re-request checkout WITHOUT editing any price field, compare server-generated total
- After each cart mutation verify productId, quantity, currency, subtotal, discount, shipping, tax, total all describe the SAME current cart state; an older quote/session/cart-revision ID still valid after a dependent mutation is a stale-state signal
- Independently inspect payment URLs in a separate browser profile: does possession alone authorize, does it expire, is it bound to correct user+order
- Check whether a hash/signature can be recomputed after changing amount/order, or is optional


## Exploitation
- Parameter manipulation: alter Success/Referrer/Callback plus amount, currency, quantity, product/order ID, discount, shipping; a client-side false->true must never mark an order paid
- Parameter removal: drop expected params to trigger insecure fallback/default behavior
- Stale pricing state abuse: backend builds derived pricing object for cart state A, accepts transition to state B, reuses state-A pricing -> attacker-beneficial total (repeat around quantity, item replace/remove, coupons, bundles, shipping methods, subscription options, promotion activation/deactivation)
- Approval/capture/delayed-settlement confusion: merchant grants full order on an EARLIER state (approved/authorized) than actual capture; let payment fail or stay uncaptured, check if access persists; for partial captures compare amount actually captured vs goods fulfilled
- Numeric edge cases: negative amounts/quantities, integer overflow by repeated add, rounding asymmetry, currency arbitrage (see payloads)
- Cookie tampering: modify payment-status/auth values stored in cookies
- Session hijacking: test replay and cross-account substitution of checkout/payment tokens (owned accounts only)
- Response tampering: modify browser-visible response to simulate success (presentation only; real flaw if fulfillment follows); replay/reorder/duplicate/omit callbacks to test idempotency
- Webhook forgery: send forged 'payment succeeded' event with no signature, wrong signature, or replay an old signed event


## Escalation
- Do not stop at a checkout preview or browser-rendered amount — trace the reduced server-side total through order creation and the payment request/callback
- If final stage recalculates authoritative amount -> limited impact; if it accepts and fulfills the stale/lower amount -> server-side price manipulation (full impact)
- Confirm real fulfillment action (download, entitlement use, booking confirmation, shipment) — a success page alone is not evidence


## Payloads
```
Negative quantity in POST /cart to lower order total (PortSwigger high-level logic lab)
Negative transfer amount e.g. -1000 passes a 'lower than balance' check and moves money the wrong way; also test negative delivery fees
Integer overflow: add same item repeatedly past per-request limit (e.g. 99) until total wraps past 2147483647 / 4294967295 into large negative, then trim into available credit range
Rounding: amounts with more decimals than the currency supports; compare both debit and credit balances
Currency arbitrage: pay in one currency, request refund in another to profit on conversion-rate delta
Forged webhook: 'payment succeeded' event with missing/wrong signature or replayed signed event
```


## Tools
- Intercepting proxy (Burp) to intercept/modify requests and responses and replay callbacks
- Merchant sandbox / explicitly authorized reversible orders for capture-confusion tests


## Notes
- Floor discipline: test only with sandbox payments or tester accounts; check server-side result each time (gateway total, both tester balances, refund amount); no abuse of real payment systems
- A successful browser return or gateway approval is NOT proof of a completed charge
- Even when the server computes the price, it still trusts the numbers you send (quantities, transfer/refund amounts, fees)


## Related
- race-condition.md#checkout-snapshot--balance-masking (concurrent cart changes / credit redemption)
- mass-assignment-cwe-915.md#4-high-value-abuse-patterns (writable billing fields)
- web-api-pentesting.md#request-and-parameter-signatures (hash/sign/checksum)
- webhook-security.md (webhook forgery)

---

