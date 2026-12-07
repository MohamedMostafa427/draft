---
name: mfa-bypass
description: "Hunt MFA / 2FA bypass — 7 distinct patterns. (1) MFA not enforced on sensitive endpoints (password change, email change accept without MFA challenge), (2) MFA-step skip via direct navigation to post-login URL, (3) MFA-token replay (same code accepted twice), (4) brute-force the 6-digit OTP without rate limit (10^6 attempts at server speed), (5) race condition on OTP validation, (6) recovery-code dump via /api/me, (7) backup factor downgrade (SMS factor with no rate limit). Plus the chain: cookie theft + password oracle + no step-up = ATO without MFA challenge. Detection: trace auth flow in Burp, find every state transition, check if MFA is middleware-gated vs per-endpoint, check OTP entropy and rate limit on OTP-validate. Validate: attacker session reaching post-MFA state. Use when hunting auth bypass, MFA flows, chaining primitives toward ATO."
---

# mfa-bypass — consolidated hunting skill

> **Consolidated skill.** Collected into one place from: `hunt-mfa-bypass`.
> Original `hunt-*`/`*-hunter-agent` skills moved to `~/.claude/skills/.trash/`; the `bug-bounty`/`bb-local-toolkit`/`sec-88` mega-skills were mined but left intact.

# ═══ Part 1 — Deep hunting skill (from mfa-bypass) ═══

## 19. MFA / 2FA BYPASS
> Growing bug class — 7 distinct patterns. Pays High/Critical when it enables ATO without prior session.

### Pattern 1: No Rate Limit on OTP
```bash
# Test with ffuf — all 1M 6-digit codes
ffuf -u "https://target.com/api/verify-otp" \
  -X POST -H "Content-Type: application/json" \
  -H "Cookie: session=YOUR_SESSION" \
  -d '{"otp":"FUZZ"}' \
  -w <(seq -w 000000 999999) \
  -fc 400,429 -t 5
# -t 5 (slow down) — aggressive rates get 429 or ban
```

### Pattern 2: OTP Not Invalidated After Use
```
1. Login → receive OTP "123456" → enter it → success
2. Logout → login again with same credentials
3. Try OTP "123456" again
4. If accepted → OTP never invalidated = ATO (attacker sniffs OTP once, reuses forever)
```

### Pattern 3: Response Manipulation
```
1. Enter wrong OTP → capture response in Burp
2. Change {"success":false} → {"success":true} (or 401 → 200)
3. Forward → if app proceeds → client-side only MFA check
```

### Pattern 4: Skip MFA Step (Workflow Bypass)
```bash
# After entering password, app sets a "pre-mfa" cookie → redirects to /mfa
# Test: skip /mfa entirely, access /dashboard directly with pre-mfa cookie
# If app grants access without MFA = auth flow bypass = Critical
curl -s -b "session=PRE_MFA_SESSION" https://target.com/dashboard
```

### Pattern 5: Race on MFA Verification
```python
import asyncio, aiohttp

async def verify(session, otp):
    async with session.post("https://target.com/api/mfa/verify",
                            json={"otp": otp}) as r:
        return r.status, await r.text()

async def race():
    cookies = {"session": "YOUR_SESSION"}
    async with aiohttp.ClientSession(cookies=cookies) as s:
        # Send same OTP simultaneously from two browsers
        results = await asyncio.gather(verify(s, "123456"), verify(s, "123456"))
        print(results)
asyncio.run(race())
```

### Pattern 6: Backup Code Brute Force
```
Backup codes: typically 8 alphanumeric = 36^8 = ~2.8T (too large)
BUT: check if backup codes are only 6-8 digits = 1-10M range = feasible with no rate limit
Also test: can backup codes be reused after exhaustion? Some apps regenerate predictably.
```

### Pattern 7: "Remember This Device" Trust Escalation
```
1. Complete MFA once on Device A (attacker's browser)
2. Capture the "remember device" cookie
3. Present that cookie from a new IP/browser
4. If MFA skipped = device trust not bound to IP/UA = ATO from any location
```

### MFA Chain Escalation
```
Rate limit bypass + no lockout = ATO (Critical)
Response manipulation = client-side only check = Critical
Skip MFA step = auth flow bypass = Critical
OTP reuse = persistent session hijack = High
```

---

## Related Skills & Chains

- **`ato`** — MFA bypass is a primitive; ATO is the destination. Chain primitive: cookie theft (via XSS or session-fixation) + password oracle (login response timing/length diff reveals valid passwords without lockout) + no MFA step-up on password-change endpoint = persistent ATO without ever facing the OTP challenge → password rotated, attacker locks victim out.
- **`race-condition`** — Pattern 5 (OTP race) lives in race-condition territory; load both skills together. Chain primitive: same 6-digit OTP submitted via 20 parallel HTTP/2 streams (single-packet Turbo Intruder attack) before the server marks it used → 1 success + 19 "already-used" → race window confirmed → attacker doesn't need to brute, just guesses once and parallelizes → ATO.
- **`auth-bypass`** — MFA-step-skip is auth-flow bypass at the workflow layer. Chain primitive: pre-MFA cookie issued after password step + direct navigation to `/dashboard` skipping `/mfa` route + server only middleware-gates `/mfa` not `/dashboard` = full post-auth access from password-only state → MFA never enforced because the route gate was misplaced.
- **`misc`** — Recovery-code dump via `/api/me` is a misc-class info disclosure that becomes Critical when chained. Chain primitive: `/api/me` returns full user object including `backup_codes` array (plaintext, never rotated) → attacker with any read-IDOR or XSS exfils backup codes → uses one backup code → MFA satisfied → ATO without OTP knowledge.
- **`security-arsenal`** — Pull the OTP-brute-force payload section (000000-999999 wordlist generator, ffuf rate-limit-evasion patterns with `-t 5 -p 0.5-2`, distributed-IP rotation via proxychains) and the JWT-token-replay table when "MFA satisfied" claim lives in a JWT claim that can be forged.
- **`triage-validation`** — Run the Pre-Severity Gate before claiming Critical on an MFA bypass that only works when the attacker already has the password. Standalone MFA bypass is High; chained-with-password-oracle is Critical; chained-with-cookie-theft-only is Critical. The chain question separates the two.

---

## Related sec-88 references (left in place, not dismantled)

- `~/.claude/skills/sec-88/references/features-abuse.md`
- `~/.claude/skills/sec-88/references/web-recon-auth.md`


# ═══ Technique cards (folded from methodology/cards/vuln) ═══

_1 technique card folded into this skill:_

- `2fa-bypass.md`

## Cross-references (full text lives in the sibling skill)

- `account-takeover.md` — primary home: `ato` skill
- `rate-limit-bypass.md` — primary home: `rate-limit-bypass` skill

## Cards

<!-- card:2fa-bypass.md -->
### ▸ 2FA / MFA / OTP Bypass
*source: `methodology/cards/vuln/2fa-bypass.md`*

# 2FA / MFA / OTP Bypass

`pentesting-web/2fa-bypass.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/2fa-bypass.md)

> Taxonomy of multi-factor bypasses: direct endpoint/state access, token reuse/cross-account, credentials minted while MFA pending, brute-force and rate-limit evasion, remember-me/OAuth/passkey downgrades, race conditions, password-reset disabling 2FA, and unenforced OIDC step-up (acr/amr/auth_time).

## Fire when you see (fingerprints)
- Post-login/authenticated endpoints reachable before OTP submission
- Remember-me checkbox setting persistent cookie at password step
- OIDC/OAuth with acr_values / max_age in authorization request; acr/amr/auth_time claims in ID token
- WWW-Authenticate: Bearer error="insufficient_user_authentication"
- Client-side flags: "mfaVerified":true, elevated=1 cookie
- /v*/ versioned API paths; subdomains hosting older auth app
- OTP page disclosing phone number; backup codes auto-generated on 2FA enable
- Step-up prompt only before sensitive actions (email change, add payee, export, admin)


## Detection
- Request post-login endpoint directly; confirm server (not just UI) enforces MFA state — also test correctly-spelled Referer header reliance
- Compare cookies before/after MFA; open clean browser with only the remember-me cookie and request authenticated page
- OAuth-provider: use MFA-pending cookie to run authorization-code flow, check if code exchanges for tokens before MFA (validate token against protected resource, not just redirect)
- Brute-force: check attempt limit, keep intruder open past rate-limit trigger (valid OTP may return 200 while invalids 401), slow brute, resend resets limit, internal actions unlimited, infinite OTP regen
- Race: send same OTP/recovery code concurrently — check atomic validation+consumption
- Step-up: remove/downgrade acr_values & max_age, call sensitive endpoint with normal-login token, use stale auth_time, reuse elevated session for other actions, tamper client-side elevated flag


## Exploitation
- Direct endpoint access / navigation-metadata (Referer) trust bypass
- Token reuse of previously-used code; unused token from attacker account accepted for victim account (missing binding to account/session/purpose/transaction)
- Token exposed in response body
- Email verification link (account creation) grants access without 2FA
- Session manipulation: transplant MFA-completed state into another pre-auth session
- Credentials minted while MFA pending: remember-me persistent cookie usable pre-OTP; OIDC authorize endpoint returns exchangeable code before TOTP (tinyauth GHSA-3q28-qjrv-qr39, phpMyFAQ GHSA-hvj7-4fmg-53cr)
- Password-reset flow that logs user in post-reset bypasses 2FA; reusable reset link; password reset disables 2FA entirely
- OAuth/OIDC compromise: upstream IdP control bypasses local MFA if relying party accepts weaker federated session
- Passkey/FIDO fallback downgrade: unsupported User-Agent removes FIDO, offers weaker OTP method (AiTM reverse proxy spoofs compatibility)
- Remember-me: predictable cookie value; X-Forwarded-For IP impersonation
- Backup-code access-control flaw via CORS misconfig/XSS; OTP construction from predictable/client-supplied data reproducible
- Unenforced step-up: sensitive action succeeds without stronger acr/amr or with expired auth_time; client-side elevated flag tampering


## Escalation
- MFA bypass → full account takeover of controlled test account B
- Credential-issuance-before-MFA → persistent authenticated session / token → ATO
- Step-up bypass → privileged action (email change → further ATO, add payee, data export, admin area)
- Passkey downgrade → weaker-assurance session; compare acr/amr/resource access to prove impact


## Bypasses
- Server trusting Referer/navigation metadata as MFA proof
- Rate-limit keyed only client-side (JS) — replay request directly
- Rate-limit triggers 401 for wrong codes but 200 leaks on valid one even after limit
- Resend code resets rate limit; decoy requests mislead throttling
- acr_values is only a request — remove it / downgrade it if client never verifies returned claims
- Older subdomains / /v*/ API versions lacking current MFA requirement


## Payloads
```
acr_values and max_age removed from authorization request, then login without MFA
Authenticated page requested with only the remember-me cookie in a fresh browser
Concurrent submission of identical OTP/recovery code (race)
X-Forwarded-For: <victim-ip>
Client flag edit: "mfaVerified": true / elevated=1
```


## Tools
- Burp Intruder (keep open past rate-limit; compare response deltas)
- OAuth/OIDC token decoders (inspect acr/amr/auth_time)


## Notes
- Key distinction throughout: credential/token ISSUANCE vs mere access to the OTP page — always validate the resulting cookie/token against a protected resource
- Use two operator-controlled accounts for cross-account/session-transplant tests
- RFC 9470 defines the step-up challenge; OIDC Core requires client to verify acr and auth_time
- SMS resend costs the company but does not itself bypass 2FA


## Related
- pentesting-web/oauth-to-account-takeover.md
- pentesting-web/phone-number-injections.md (OTP rate-limit bypass)
- pentesting-web/403-and-401-bypasses.md (session-scoped authz state reuse)
- network-services-pentesting/pentesting-web/proxmox-ve.md (TFA state confusion)

---

