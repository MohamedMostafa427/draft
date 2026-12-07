---
name: sec-88
description: >-
  Mosaad Sallam's sec-88 security knowledge base, crawled and distilled into a local reference skill
  (234 pages, 13 reference docs). Strongest on practical, payload-level tradecraft that complements the
  class skills: per-FEATURE abuse playbooks (2FA, CAPTCHA, registration, password/email reset & change,
  newsletter, reviews, rich-text, messaging, money/cart/coupon, file upload, billing, webhooks, API keys),
  INDUSTRY checklists (financially-oriented webapps, localization/translation apps), web recon & JS mining,
  authentication (JWT, SAML, OAuth/SSO, Auth0), access control (IDOR/BAC, 403 bypass), injection (XSS/HTML,
  self-XSS/SOME/XSSI/postMessage, IDN homograph, SQLi/NoSQLi, SQL→RCE, command injection, SSTI, XXE, LFI/RFI,
  SSRF, secondary-context, URL-filter bypass, DNS rebinding), request-level attacks (CSRF, CORS, CRLF,
  Host-header, HTTP request smuggling, open redirect, CSPT/CSPT2CSRF, correlation-header injection), session
  & cache attacks (session fixation/puzzling, cookie injection, web cache deception/poisoning, WebSocket
  CSWSH, Next.js/Nuxt middleware cache-poisoning-DoS & bypass, prototype pollution, .NET/IIS/AEM), takeovers
  (subdomain, dangling-NS, dependency confusion, broken-link), AI security (MCP bug hunting, LLM/prompt-injection
  checklist), API security (GraphQL + REST OWASP API Top 10, BOLA, mass assignment), Android & iOS app pentest
  (components, deeplinks, intents, Frida/Drozer/Smali, SSL-pinning bypass), network/AD/privesc/BOF, cloud/SaaS
  (Salesforce, Firebase, S3, Cognito), and 28 real-world bug-bounty write-ups with concrete exploit chains.
  Use as a payload/checklist/methodology lookup when hunting any of these classes, when abusing a specific
  product feature, when fingerprinting a stack, or when you want a disclosed-report chain to pattern-match against.
  Source: https://sallam.gitbook.io/sec-88/ (crawled 2026-06-23).
metadata:
  source: https://sallam.gitbook.io/sec-88/
  crawled: 2026-06-23
  pages: 234
  reference_files: 13
---

# sec-88 — Distilled Security Knowledge Base

A local mirror-by-distillation of **Mosaad Sallam's `sec-88` GitBook** (`https://sallam.gitbook.io/sec-88/`).
234 source pages were crawled and compressed into 13 dense, operator-focused reference files under
[`references/`](references/). This is a **lookup/methodology layer** — payloads, bypass strings, checklists,
tool commands, and disclosed-report chains — meant to sit alongside the existing `class` skills, not replace them.

## How to use this skill

1. **Identify the class or feature** you're testing (e.g. "password reset", "GraphQL", "Next.js cache", "Android deeplink").
2. **Open the matching reference file** from the table below and pull the relevant payloads/checklist.
3. For a class that also has a dedicated `class` skill (XSS, IDOR, SSRF, SQLi, OAuth, etc.), use this for the
   **extra payloads / feature-specific angles / real chains**, and the `class` skill for the validated report-grade methodology.
4. Everything here is **leads to validate**, not findings. Run every candidate through `/triage` (7-Question Gate) before reporting.

> **Live lookups against the source** (when you need something not captured here): every GitBook page serves clean
> markdown by appending `.md` to its URL, and supports dynamic Q&A via `GET <page-url>.md?ask=<url-encoded-question>`.
> Full machine index: `https://sallam.gitbook.io/sec-88/llms.txt`. Page sitemap: `.../sitemap-pages.xml`.

## Reference map

| File | What's in it |
|---|---|
| [`references/methodologies-checklists.md`](references/methodologies-checklists.md) | End-to-end hunting methodology (recon→feature abuse), per-vuln-class deep dives, **financial** & **localization** industry checklists, framework/service/SaaS fingerprint checklist, LLM & Android playbooks. **Start here when planning a hunt.** |
| [`references/features-abuse.md`](references/features-abuse.md) | **Per-feature abuse playbook** — 2FA, CAPTCHA, registration, reset/change email & password, logout, ban, comments, contact-us, invites, messaging, newsletter, reviews, rich-text editor, social sharing, money/cart/coupon, file upload, name/phone change, billing/shipping, webhooks, API keys. |
| [`references/web-recon-auth.md`](references/web-recon-auth.md) | Web recon, dorking & JS mining; authentication (JWT, SAML, OAuth/SSO basics→ATO, Auth0); access control (IDOR/BAC, 403 bypass), registration/ATO, parameter & JSON fuzzing. |
| [`references/web-injection.md`](references/web-injection.md) | Injection & request-level: XSS/HTML-injection, self-XSS/SOME/XSSI/postMessage, IDN homograph, SQLi/NoSQLi, SQL→RCE, OS command injection, SSTI, XXE, LFI/RFI, SSRF, secondary-context, URL-filter bypass, DNS rebinding, CSRF, CORS, CRLF, Host-header, request smuggling, open redirect, CSPT/CSPT2CSRF, X-Correlation injection. |
| [`references/web-modern-session-defense.md`](references/web-modern-session-defense.md) | Session fixation/puzzling, cookie injection; web & WebSocket cache deception/poisoning; **Next.js/Nuxt middleware cache-poisoning-DoS & auth bypass**; prototype pollution (client+server); .NET/IIS/AEM; subdomain/DNS/dependency/broken-link takeovers; browser & WAF & TLS defense model + bypasses. |
| [`references/ai-security.md`](references/ai-security.md) | **MCP bug hunting** (recon, tooling, 5-phase methodology, CVEs) + **LLM hacking checklist** (OWASP LLM Top 10, prompt injection, indirect injection, jailbreaks, markdown exfil, DoS). |
| [`references/api-sec.md`](references/api-sec.md) | GraphQL (recon, introspection, DoS, injection, auth bypass, CSRF/CSWSH, tooling, checklist) + REST OWASP API Top 10 (BOLA, broken auth, mass assignment, excessive data, improper assets, SSRF, evasion). |
| [`references/android-appsec.md`](references/android-appsec.md) | Android architecture/permissions, the 4 components + WebView/deeplink/intent-redirection/task-hijack attacks, RE & Smali/Frida/Drozer, SSL-pinning/root/emulator bypass, Janus, full APK checklist. |
| [`references/ios-appsec.md`](references/ios-appsec.md) | iOS protections, lab/jailbreak setup, IPA acquisition, Burp interception, Frida/Objection pinning & jailbreak bypass, MobSF, binary RE/patching. |
| [`references/network-sec.md`](references/network-sec.md) | Port/protocol map, per-service enumeration & attacks, vuln scanning, password/client-side attacks, tunneling/pivoting, Linux/Windows privesc, buffer overflow, AV evasion, Active Directory chains. |
| [`references/cloud-sec.md`](references/cloud-sec.md) | Salesforce (Aura/Apex/SOQL), Firebase (RTDB/Firestore/Identity Toolkit/FCM), S3 buckets, Amazon Cognito (User/Identity Pools, federation) — payloads, CLI, dorks, checklists. |
| [`references/writeups.md`](references/writeups.md) | 28 real bug-bounty write-ups distilled into reusable chains: OAuth/reset/OTP ATO, BAC/IDOR/role-escalation, JSON-CSRF, XSS→HttpOnly-cookie theft, subdomain takeover, AI abuse, automation (GitHub Actions, n8n, apkX), agentic Claude-Code hunting. |
| [`references/misc.md`](references/misc.md) | Web3 audit roadmap, thick-client AppSec, Burp tips, free VPS/OOB infra, shell/transfer/sniffing one-liners, `window.location` DOM-XSS source map. |

## Highest-signal items that complement the existing class skills

These are the angles in sec-88 that are *thinner or absent* in the local `class` set — reach here first for them:

- **Feature-by-feature abuse** (`features-abuse.md`) — the single most useful file when you have a live authed app
  and want a checklist for the exact feature in front of you (e.g. coupon stacking, negative quantities, money-limit
  bypass via negative values, guest-order→register email-history IDOR, refund/currency arbitrage races).
- **Email-parameter ATO matrix** (`methodologies-checklists.md` → Registration/Reset) — the full list of
  `victim@x.com@attacker.com`, array/CC/BCC, `%0a%0d`, null-byte and case-variation payloads for account takeover via email fields.
- **Modern-framework cache attacks** (`web-modern-session-defense.md`) — Next.js & Nuxt middleware
  cache-poisoning-DoS and middleware **auth bypass** test plans; directly relevant to JS-framework targets.
- **Session puzzling** & **parser-flaw access bypass** & **secondary-context** — niche access-control bypass
  classes with concrete repro steps (`web-modern-session-defense.md`, `web-injection.md`).
- **MCP bug hunting** (`ai-security.md`) — a 5-phase methodology + CVE list for the newest AI attack surface.
- **Cloud/SaaS** (`cloud-sec.md`) — Salesforce Aura/Apex/SOQL and Cognito Identity-Pool chains beyond the generic cloud skill.
- **Industry checklists** (`methodologies-checklists.md`) — financial-app and localization/translation-app specific test cases.

## Discipline reminder

This skill is a **lead generator**. Exposure ≠ severity; a payload that fires ≠ a finding. Confirm with
controlled accounts only, capture minimal proof, and pass `/triage` before drafting. Honest impact > dramatic claims.
