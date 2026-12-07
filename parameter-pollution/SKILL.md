---
name: parameter-pollution
description: HTTP Parameter Pollution and JSON/key-collision confusion. Duplicate query/body/JSON keys parsed differently across the stack to bypass validation, overwrite server-set values, reach a different handler, or smuggle extra parameters (including server-side SSPP). Triggers: repeated parameters, array or key collisions, inconsistent framework parsing between proxy and app. Use when duplicating or colliding parameters changes which value the backend trusts — escalates to OTP/reset ATO and SSRF.
---

# parameter-pollution — consolidated hunting skill

> **Consolidated skill (card-built).** Folded from the methodology/cards/vuln library; card sources are cited inline. The cards directory under the engagement tree is left intact.

# ═══ Technique cards (folded from methodology/cards/vuln) ═══

_1 technique card folded into this skill:_

- `parameter-pollution.md`

## Cross-references (full text lives in the sibling skill)

- `timing-attacks.md` — primary home: `timing-attacks` skill

## Cards

<!-- card:parameter-pollution.md -->
### ▸ HTTP Parameter Pollution & JSON Injection
*source: `methodology/cards/vuln/parameter-pollution.md`*

# HTTP Parameter Pollution & JSON Injection

`pentesting-web/parameter-pollution.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/parameter-pollution.md)

> Duplicate or malformed HTTP parameters and JSON keys are resolved differently by front-end vs back-end (or edge vs app), letting an attacker override values, smuggle parameters into internal APIs, or bypass validation and authorization.

## Fire when you see (fingerprints)
- Security-sensitive actions keyed on a single param: ?from=, ?email=, ?api_key=, ?otp=, reset tokens, 2FA settings
- Backends that build server-side requests to internal APIs from user input (SSPP / PostgREST/Supabase /rest/v1/)
- Known stack parsing quirks (PHP+Apache last-wins, Flask/Go first-wins, Spring/Express concatenate)
- JSON APIs parsed by different libraries front-end vs back-end (GoJay, json-iterator, GSON, simdjson)
- Rails endpoints accepting JSON arrays as root value (exposes synthetic _json param)
- Client-side links/forms that reflect a parameter value into a generated URL


## Detection
- Duplicate each param in query/body (a=1&a=2) and observe concatenation vs first vs last vs error
- Client-side HPP: inject URL-encoded & as %26HPP_TEST into a reflected param, look for decoded &HPP_TEST / &HPP_TEST in output links/forms
- SSPP probes: add %26 (extra param), %23 (truncate downstream query), or duplicate to override
- JSON duplicate keys {"test":"user","test":"admin"} and compare which value each tier uses
- JSON key-collision chars: raw \x0d, lone surrogate \ud800, trailing ", backslash escapes — see if backend keeps a second key
- Fingerprint stack with Wappalyzer to predict precedence


## Exploitation
- Override transaction/recipient: ?from=A&to=B&amount=X&from=C charges wrong account
- OTP/email hijack: duplicate email param — first used to generate OTP, last used to deliver it to attacker address
- API-key takeover: append second api_key param; last-wins server updates key to attacker value
- SSPP into internal API: name=peter%26name=carlos&back=/home -> downstream /users/search?name=peter&name=carlos&publicProfile=true
- PostgREST pollution: injected params become filters/column selects/embeds/order on Supabase backend
- JSON key-collision to bypass value restrictions: {"role":"administrator\ud800"} / {"role":"administrator\"\"} — front validates one value, back uses the other
- JSON comment truncation {"test":2,"extra":/*,"test":1*/} splits parsers; numeric representation ambiguity (huge int -> 0 / 9.99e95) for parser desync
- Rails _json juggling: {"id":123,"_json":[456,789]} to create unexpected param shape bypassing a check consumed later


## Escalation
- Param override on reset/2FA/api-key flows -> account takeover
- SSPP -> read private fields / escalate privilege via injected publicProfile=true-style params
- JSON interop bypass of authz check -> privilege escalation when validator and consumer disagree


## Bypasses
- PHP ignores everything after %00 in a param name; name[] treated as array; last-wins
- Ruby/WEBrick splits on both & and ;, first-wins, no name[]
- JSON front/back key-collision (raw CR, unpaired surrogate, duplicate quote, mid-string backslash) to smuggle backend value past front-end validation
- Comment-based JSON key hiding exploiting non-standard comment-tolerant parsers


## Payloads
```
https://victim/send/?from=accountA&to=accountB&amount=10000&from=accountC
GET /userSearch?name=peter%26name=carlos&back=/home
%26HPP_TEST
{"test": 1, "test": 2}
{"role": "administrator\ud800"}
obj = {"description":"x","test":2,"extra":/*, "test":1, "extra2": */}
{"id":123,"_json":[456,789]}
```


## Tools
- Burp Suite (duplicate/craft params)
- Wappalyzer (stack fingerprint)


## Notes
- Precedence by stack (from HPP-in-2024): PHP/Apache last; Flask/Werkzeug first; Django last; Go first (no name[]); Express/NodeJS concatenate (name[] recognized); Spring MVC concatenates & recognizes name[]; Ruby WEBrick first & splits on ;
- HTTP spec does not define multi-param semantics — behavior is per-implementation
- Front may trust first JSON occurrence while back uses second (deserialize vs serialize inconsistency: obj["test"]==1 but toString==2)


## Related
- json-xml-yaml-hacking.md
- supabase-postgrest.md#query-string-pollution-in-backend-built-postgrest-urls
- PortSwigger server-side-parameter-pollution

---

