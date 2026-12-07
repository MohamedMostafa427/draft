---
name: webhook-security
description: Inbound webhook and callback security. Forging provider webhook calls by defeating signature verification — missing check, timing-unsafe compare, replay, or leaked signing secret — to trigger payment fulfillment, state changes, or privilege grants. Triggers: /webhook, /callback, /ipn endpoints, X-Signature/HMAC headers, payment-provider integrations. Use when a webhook handler drives business logic and its authenticity check is weak — chains to business-logic abuse.
---

# webhook-security — consolidated hunting skill

> **Consolidated skill (card-built).** Folded from the methodology/cards/vuln library; card sources are cited inline. The cards directory under the engagement tree is left intact.

# ═══ Technique cards (folded from methodology/cards/vuln) ═══

_1 technique card folded into this skill:_

- `webhook-security.md`

## Cross-references (full text lives in the sibling skill)

- `bypass-payment-process.md` — primary home: `business-logic` skill

## Cards

<!-- card:webhook-security.md -->
### ▸ Webhook Security (Inbound Webhook Forgery)
*source: `methodology/cards/vuln/webhook-security.md`*

# Webhook Security (Inbound Webhook Forgery)

`pentesting-web/webhook-security.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/webhook-security.md)

> Inbound webhook receivers that skip or weaken HMAC signature verification let an attacker POST forged, replayed, or field-modified provider events to drive high-impact state changes (mark orders paid, grant access, create users, trigger deploys).

## Fire when you see (fingerprints)
- Public, session-less receiver paths: /webhook, /webhooks/<provider> (e.g. /webhooks/stripe, /webhooks/github), /hooks/, /callback, /ipn, /notify
- Signature headers in traffic/docs: X-Hub-Signature-256 (GitHub), Stripe-Signature (t=,v1=), X-Slack-Signature + X-Slack-Request-Timestamp
- Integration setup pages saying 'add this URL to your provider dashboard'
- Receiver that acts on event JSON (order paid, deployment, user creation)


## Detection
- Find receivers in integration setup pages/docs, JS bundles, API specs, route lists and common paths
- Build a valid-looking event from the provider's public event format for an object you own
- Send variants and compare BOTH response and side-effect (order status, deployment, created user): (a) no signature header, (b) wrong/all-zero signature, (c) empty signature header
- Replay a legitimately-signed event (from your own sandbox integration) later and against a different object; for timestamped schemes test an event older than tolerance
- Change one signed field (amount, status) WITHOUT changing the signature — acceptance means signature doesn't cover raw body or isn't checked


## Exploitation
- No verification at all: any request with right JSON shape is processed
- Header-presence-only: any value in X-Hub-Signature-256 / Stripe-Signature accepted
- Optional verification: check runs only when a secret is configured (Stripe 'if endpoint_secret', GitHub omits header when no secret) — empty secret in one env silently disables
- No recency/replay check: replay a captured correctly-signed event (Stripe tolerance 0 or verifier ignoring t=)
- Non-constant-time comparison (== instead of constant-time) — timing side channel


## Escalation
- Severity = severity of the triggered action: fulfill orders / grant account access / modify records / create users / start deployments
- For payment-status fulfillment on unsettled payments, chain to Bypass Payment Process


## Bypasses
- Empty/absent secret disables verification (GitHub drops header; Stripe skips 'if endpoint_secret')
- Stripe tolerance=0 disables recency check enabling replay
- Any-value acceptance when only header presence is checked


## Payloads
```
curl -X POST $URL -H 'X-GitHub-Event: push' -d '{"ref":"refs/heads/main","repository":{"full_name":"tester/test-repo"}}' (no signature)
-H 'X-Hub-Signature-256: sha256=00000...00' (wrong signature)
-H 'X-Hub-Signature-256:' (empty header)
GitHub HMAC test vector: secret 'It\'s a Secret to Everybody', payload 'Hello, World!' => sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17
```


## Notes
- Schemes use HMAC-SHA256 over the RAW request body; Stripe (t=xxx,v1=yyy) and Slack (v0:<timestamp>:<raw body>) also bind a timestamp (default 5-min tolerance)
- Re-serializing JSON usually breaks legitimate verification and is NOT by itself proof of a forgery bypass — demonstrate via side effect
- This page is about RECEIVING webhooks; user-registered outbound-fetch URLs are SSRF instead


## Related
- ssrf-server-side-request-forgery/
- bypass-payment-process.md

---

