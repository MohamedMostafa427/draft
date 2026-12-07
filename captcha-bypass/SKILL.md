---
name: captcha-bypass
description: Defeating CAPTCHA and anti-automation challenges. Covers missing server-side verification, token reuse/replay, response-value prediction, race between solve and submit, accessibility/audio fallbacks, and third-party solver chaining. Triggers: a CAPTCHA gating login, signup, OTP, or checkout whose binding to the protected action is weak or stateless. Use when a CAPTCHA is the only brake on brute force or mass abuse, feeding rate-limit-bypass and ATO.
---

# captcha-bypass — consolidated hunting skill

> **Consolidated skill (card-built).** Folded from the methodology/cards/vuln library; card sources are cited inline. The cards directory under the engagement tree is left intact.

# ═══ Technique cards (folded from methodology/cards/vuln) ═══

_1 technique card folded into this skill:_

- `captcha-bypass.md`

## Cards

<!-- card:captcha-bypass.md -->
### ▸ Captcha Bypass
*source: `methodology/cards/vuln/captcha-bypass.md`*

# Captcha Bypass

`pentesting-web/captcha-bypass.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/captcha-bypass.md)

> CAPTCHA is only a rate-abuse control; test whether the server actually binds each solution to the action, session, challenge and expiry — many implementations can be skipped, replayed, or automated.

## Fire when you see (fingerprints)
- A captcha parameter/token in a POST body gating registration, login, reset, comment or purchase
- Captcha value present in page source / cookies
- Math-style or limited-image-set captchas
- Third-party captcha widgets: reCAPTCHA, hCaptcha, DataDome, AWS WAF CAPTCHA, GeeTest, Cloudflare Turnstile


## Detection
- Omit the captcha parameter entirely and resubmit
- Submit the captcha parameter present but empty
- Switch HTTP verb (POST->GET/other) and data format (form<->JSON) to see if captcha validation is skipped on the alternate path
- Search page source and cookies for the captcha value being stored/reused
- Replay a previously successful captcha value; reuse one value across sessions or the same session ID
- Test whether the attempt limit is per-IP or per-session only, and whether normal app flows reset the counter


## Exploitation
- Value extraction and reuse: harvest captcha answer from source/cookie, or replay an old valid token
- Session manipulation: reuse the same solved captcha across requests/sessions
- Automate math captchas by computing the expression
- Image captchas with a limited unique set: enumerate and map each image to its MD5 hash for lookup
- OCR character challenges with Tesseract; audio captchas via speech-to-text
- Rotate test-owned session IDs or authorized source IPs to defeat IP/session-bound limits


## Escalation
- Captcha skip -> unlimited brute force / credential stuffing / account enumeration / spam / scalping on the gated flow


## Bypasses
- Parameter omission
- Empty captcha value
- Captcha token replay / cross-session reuse
- HTTP verb change and content-type swap
- IP + session rotation when limits are bound only to those


## Tools
- Tesseract OCR
- CapSolver (commercial solver API / Chrome+Firefox extensions; reCAPTCHA, DataDome, AWS, GeeTest, Turnstile)
- speech-to-text services for audio captcha


## Notes
- Treat any external solver as a data processor: only test in-scope accounts/challenges and never send sensitive screenshots, tokens or production user data without approval
- Do not evade third-party controls outside agreed scope


## Related
- pentesting-web/rate-limit-bypass.md

---

