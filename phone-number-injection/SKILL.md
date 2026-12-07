---
name: phone-number-injection
description: Phone-number parameter injection and OTP-flow abuse. Covers tel-URI/E.164 normalization discrepancies, extra-digit and extension injection, and country-code or format confusion that reroute or duplicate OTP delivery, bypass rate limits, or take over accounts. Triggers: phone fields in signup/2FA/reset, SMS OTP delivery, inconsistent normalization between validation and send. Use when a phone number drives an OTP or recovery flow.
---

# phone-number-injection — consolidated hunting skill

> **Consolidated skill (card-built).** Folded from the methodology/cards/vuln library; card sources are cited inline. The cards directory under the engagement tree is left intact.

# ═══ Technique cards (folded from methodology/cards/vuln) ═══

_1 technique card folded into this skill:_

- `phone-number-injections.md`

## Cards

<!-- card:phone-number-injections.md -->
### ▸ Phone-Number / tel URI Parameter Injection & OTP Normalization
*source: `methodology/cards/vuln/phone-number-injections.md`*

# Phone-Number / tel URI Parameter Injection & OTP Normalization

`pentesting-web/phone-number-injections.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/phone-number-injections.md)

> A tel URI phone number can carry semicolon-delimited parameters (ext, isub, phone-context) that, when validated/stored/rendered/forwarded inconsistently across components, reach injection sinks (XSS/SQLi/SSRF) or bypass exact-string controls such as OTP rate limiters.

## Fire when you see (fingerprints)
- Phone-number input fields treated as a plain string (registration, profile, 2FA/OTP enrolment, SMS delivery)
- Backend accepts tel URI suffixes / semicolon-delimited parameters: ;ext=, ;isub=, ;phone-context=
- OTP / SMS verification flow with a rate limiter keyed on the submitted phone string
- A delivery/telephony provider that normalizes parameterized numbers to one destination while the app keys state on the raw string
- Phone value later reflected, stored, logged, or forwarded to another parser/service


## Detection
- Submit phone numbers with appended tel-URI parameters (e.g. +1555...;ext=1, ;phone-context=attacker, ;isub=...) and observe whether the app accepts and how each component (validation, storage, render, SMS send) handles the suffix
- Test the suffix against plausible sinks only where data flow supports it: XSS (reflected/stored render), SQLi (DB storage/lookup), SSRF (phone-context resolved as host), parser discrepancies, downstream telephony issues
- For OTP: send multiple verification requests rotating the suffix (changing ext values) to the same base number and check whether each parameterized string gets a separate rate-limit counter while the provider delivers all to one phone


## Exploitation
- Rotate tel URI parameter values (e.g. ;ext=1, ;ext=2 ...) so a rate limiter that keys by exact submitted string grants separate OTP attempt counters for a single real destination number (OTP spraying / rate-limit bypass)
- Smuggle an injection payload inside ext/isub/phone-context that passes phone validation but reaches an XSS / SQLi / SSRF sink in a component that handles the raw suffix


## Escalation
- OTP rate-limit bypass -> brute-force the OTP for an account -> account takeover
- Suffix reaching injection sink -> stored/reflected XSS, SQL injection, or SSRF depending on the downstream component


## Bypasses
- Exact-string rate-limit / control bypass via provider-side normalization: app keys on raw parameterized string, provider collapses all variants to one destination


## Payloads
```
+15555550123;ext=1  /  ;ext=2  /  ;ext=3 (rotate for OTP counter bypass)
+15555550123;phone-context=attacker.example
+15555550123;isub=<injection>
+15555550123;ext="><script>...
```


## Notes
- Exploitability depends on the specific app's AND provider's normalization behavior - treat as a parser-discrepancy hunt, test only sinks the data flow makes plausible
- Based on RFC 3966 (tel URI) allowing ext, isub, phone-context parameters
- Technique from NahamCon EU 2022 'RTFR - Read The Bleeping RFC' (securinti)


## Diagrams to review (not in text)
- `../images/image (461).png` — Diagram of tel URI structure: global vs local number plus optional parameters (ext, isub, phone-context) - shows exactly where suffixes attach to a phone string
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (461).png
- `../images/image (941).png` — Table/diagram of example malicious phone-number parameters mapped to target issue classes (XSS, SSRF, OTP rate limits, telephony parsers) - concrete example payload strings
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (941).png
- `../images/image (116).png` — OTP spraying example showing tel URI extension (ext) values being rotated to obtain separate rate-limit counters for one destination number
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (116).png


## Related
- otp-bypass
- rate-limit-bypass
- xss
- sqli
- ssrf
- 2fa-bypass

---

