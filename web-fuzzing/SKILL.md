---
name: web-fuzzing
description: Run effective, in-scope web and API fuzzing for authorized bug bounty / VDP testing — content & directory discovery, parameter discovery, virtual-host discovery, recursion, API endpoint enumeration, HTTP-method fuzzing, 401/403 forbidden-bypass probing, and value/payload fuzzing. Use this whenever the user mentions fuzzing, ffuf/dirsearch/feroxbuster/wfuzz/kiterunner, content/dir discovery, finding hidden params or endpoints, brute-forcing paths, vhost discovery, 403/forbidden bypass, testing HTTP methods, or wordlist selection — even if they don't say the word "fuzz". Also use when chaining recon output (katana/gau/jsluice) into a fuzzing pass.
---

# Web Fuzzing — discovery & signal detection for authorized targets

Fuzzing is **recon, not exploitation**: you are discovering hidden surface (paths, params, endpoints, methods) and reading the *signal* in the responses (status / size / words / lines / timing), then handing confirmed hits to manual review. The whole game is **signal over noise** — a calibrated 20-hit list you actually read beats a 4000-line dump nobody triages.

Two rules sit above everything and never bend:

1. **Scope first.** Only fuzz hosts/paths the program authorizes. Read the rules before the first request. (§0)
2. **Forbidden ≠ filtered.** `401/403/405` and odd `400`s are the *highest-value* responses you get — they mark gated functionality. Never blanket-filter them. (§3, §4)

---

## §0. Before the first request — the scope & rate gate

Do this every engagement, before any tool runs. Skipping it is how researchers get banned and reports get closed as out-of-scope.

- **Read the program scope + rules.** Confirm the exact in-scope hosts/wildcards, any **excluded paths** (e.g. `/admin`, payment, `*/delete`), and whether automated tooling is even *permitted* — some programs forbid scanners/fuzzers outright. If a host is ambiguous, **stop and verify; do not fuzz first.**
- **Honor documented limits.** Many programs require a specific `User-Agent` (e.g. your H1/YWH handle) or cap request rate. Set them. `-H "User-Agent: bugbounty-<handle>"`.
- **Never fuzz destructive surface blind.** Do not throw wordlists at `DELETE`/admin/state-changing endpoints. Discovery is read-only by intent; if a path looks destructive, note it and test it *manually*, deliberately.
- **Pick a calm default and back off.** Start low (`-t 20 -rate 30 -p 0.1`), watch for `429`/WAF blocks/Cloudflare challenges, and **pause on the first sign of throttling** instead of grinding. Causing an outage or a WAF ban burns the program for you and everyone.

> Why it matters: the cost of over-fuzzing is asymmetric. A missed path costs you one finding; a flagged account or a degraded prod service costs you the program and your reputation. Tune for *politeness*, then escalate only if the rules allow.

Full rate/scope playbook → `references/filtering-recipes.md` (WAF-noise section) and the per-tool rate flags in `references/ffuf-flags.md`.

---

## §1. Pick the mode (route here first)

Match the goal to a mode, then jump to the example in §7. Default tool in **bold**.

| Goal | Mode | Tool | Example |
|---|---|---|---|
| Find hidden dirs/files/backups/configs (`.git`, `.env`, `.bak`, swagger) | Content discovery | **ffuf** / dirsearch / feroxbuster | §7.1 / §7.2 |
| Find undocumented GET/POST/JSON params | Parameter discovery | **ffuf** (`FUZZ` in param) / x8 / arjun | §7.3 |
| Find apps hidden behind shared IP | Virtual-host discovery | **ffuf** (`Host: FUZZ`) | §7.4 |
| Deep-walk a discovered tree | Recursion | **feroxbuster** / dirsearch `-r` | §7.5 |
| Enumerate REST routes / version prefixes | API enumeration | **kiterunner** / ffuf | §7.6 |
| Surface method-based access-control bypass, writes, perms | **HTTP-method fuzzing** | **ffuf** `-X FUZZ` | §7.7 |
| Get past a `401/403` misconfig on a gated path | **Forbidden bypass** | **ffuf** + bypass list / nomore403 | §7.8 |
| Probe a *known* param for IDOR/auth-bypass/injection *signals* | Value/diff fuzz | **ffuf** + autocalibrate | §7.9 |
| Turn katana/gau/jsluice recon into a targeted pass | Recon-fed fuzz | **ffuf** + custom list | §7.10 |

**Tool tradeoffs (don't overthink it):**
- **ffuf** — fastest, most scriptable filtering; your default for everything you want to post-process. The cost is you assemble flags yourself.
- **dirsearch** — batteries-included: built-in extension tampering, recursion, sane 4xx reporting, good defaults. Reach for it when you want a quick comprehensive pass without flag-wrangling.
- **feroxbuster** — recursion at scale done right (auto-extracts links, depth control). Best when the tree is deep.
- **katana / gau / jsluice** — *not* fuzzers; they *feed* the fuzzer. Crawl/scrape/parse to build a **custom wordlist from the real app** (§2, fired in §7.10), which beats any generic list.

---

## §2. Wordlist strategy

The list is the single biggest lever on hit quality. Order of preference:

1. **Recon-derived custom list (best).** Pull every path, param, and filename the app itself reveals: `katana`/`gau` for URLs, `jsluice`/`linkfinder` for endpoints+params buried in JS bundles, your own proxy history. Dedupe, feed back into ffuf. This finds *their* routes, not the internet's.
   - `cat katana.txt gau.txt | unfurl paths | sort -u > custom_paths.txt`
   - `jsluice urls -i bundle.js | jq -r .url` and `jsluice secrets`/`jsluice query` for params.
   - Or run `scripts/build_tech_wordlist.sh <url>` to fingerprint + assemble in one shot.
2. **Tech-aware generic lists.** Fingerprint first (`httpx -td` / `whatweb`), then pick **stack-appropriate extensions and paths** — `.php` for PHP, `.aspx,.asmx,.ashx` for IIS/.NET, `.jsp,.do,.action` for Java, framework path lists (Laravel, Rails, Spring, Django) from SecLists. Fuzzing `.php` on an IIS box wastes budget and noise.
3. **Sized baseline lists.** `raft-*-directories`/`raft-*-files` (SecLists) for a balanced pass; `assetnote` data (httparchive/`.bak`) for depth; `common.txt` for a quick smoke test.

Pick **size vs depth** by budget and politeness: small list across many hosts, or large list on one confirmed-interesting host — not both at once.

Catalog of lists + the tech→extension/list map + the **method wordlist** and **403-bypass payload list** → `references/wordlists.md`.

---

## §3. Filtering & calibration — where the signal lives

A fuzzer without calibration lies to you. Before trusting any hit:

- **Auto-calibrate.** `ffuf -ac` (or `-acc` for per-host clustering) learns the soft-404 / wildcard baseline and auto-filters it. Without it, a site that returns `200` for everything drowns you.
- **Establish a baseline manually too.** Request a definitely-bogus path (`/zzz-not-real-9f2x`) and note its status+size+words. Anything that diverges is a candidate; anything matching it is noise. This is *why* calibration matters — you are diffing against "what does 'nothing here' look like."
- **Match/filter precisely:** `-mc` match codes, `-fc` filter codes, `-fs`/`-ms` size, `-fw`/`-mw` words, `-fl`/`-ml` lines, `-fr`/`-mr` regex. Combine: filter the known-noise size *and* keep the interesting codes.

**The one filtering rule you cannot break: keep `401/403/405` (and weird `400`s) in the match set.** They are signal, not noise — gated endpoints feed the bypass mode (§4). Default to:

```
-mc 200,204,301,302,307,401,403,405,500
```
or `-mc all` and triage in post (`scripts/parse_ffuf_json.py`). Only *filter by size/words* to kill the soft-404, never filter away the forbidden codes.

Concrete recipes — "site returns 200 for everything", wildcard DNS, high length-variance, WAF noise → `references/filtering-recipes.md`.

---

## §4. Forbidden codes are the find (401/403/405)

A `403` is an admission that *something worth protecting is there*. On an **authorized** target, a misconfigured gate is a legitimate broken-access-control finding — so when discovery surfaces a `403`/`401`, probe it:

- **Path-normalization tricks:** `//path`, `/./path`, `/path/.`, trailing `/`, `/%2e/path`, `/path..;/`, `..;/`, `%20`/`%09`/`%00` suffixes, case flips, appended `.json`/`.html`/`;.css`.
- **Header overrides:** `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Custom-IP-Authorization: 127.0.0.1`, `Referer`, trailing-dot Host.
- **Method / HTTP-version swaps:** a `GET 403` that becomes `POST 200`; HTTP/1.0 downgrade; `405`→try the `Allow` methods.

**False-positive discipline (critical):** a different *status* is not a bypass — compare the **body length and a body hash** against the baseline `403`. Many "bypasses" return `200` with the same deny page or a generic error. A real bypass returns *different protected content*. `scripts/try_403_bypass.sh` does the baseline-diff for you.

Full playbook + the real-vs-false-positive method → `references/forbidden-bypass.md`. HTTP-method semantics (what each verb reveals, `Allow`/`Access-Control-Allow-Methods` reading, method→risk map) → `references/http-methods.md`.

---

## §5. Scope & rate discipline (carry this through every run)

(See §0 for the gate; these are the per-run knobs.)

- **Threads + rate + delay:** `-t` caps concurrency, `-rate` caps req/s globally, `-p 0.1` adds jitter. Sensitive/prod target → `-t 10 -rate 20 -p 0.2`. Generous program / staging → higher, within the rules.
- **Back off, don't grind:** on `429`/`503`/Cloudflare challenge, stop, lower rate, resume — or switch to a smaller list. Treat throttling as a signal to slow down, not a wall to push through.
- **Identify yourself** if the program asks (`-H "User-Agent: ..."`).
- **Stay read-only by intent:** discovery does not submit forms, delete, or mutate. Method/value fuzzing that *could* write is done deliberately and manually, never sprayed.

---

## §6. Output & chaining

- **Machine-readable output:** `ffuf -o out.json -of json` (dirsearch: `--format json -o out.json`; feroxbuster: `--json -o out.json`). Always save raw — re-triage beats re-fuzz.
- **Parse to a clean list:** `scripts/parse_ffuf_json.py out.json` → deduped URL list + a status/size summary so you read findings, not JSON.
- **Chain onward:** confirmed paths → manual review in Burp; gated paths → §4 bypass; a route list → §7.7 method matrix; the whole set → a *targeted* `nuclei -l hits.txt` pass (templates, not a blind scan). De-dupe across runs (`sort -u`) so recursion/repeat passes don't re-hammer known paths.
- **Recursion seeds:** `scripts/gen_recursion_targets.py hits.json` turns 200/301/403 dirs into the next depth-limited seed set.

---

## §7. Annotated examples (copy-paste, safe defaults baked in)

> Replace `https://target.example` with an **in-scope** host. Every example keeps `401/403/405` visible and uses polite rate caps. `$SL=/usr/share/seclists` (adjust to your install).

### §7.1 — Content discovery (ffuf, primary)
```bash
ffuf -u https://target.example/FUZZ -w $SL/Discovery/Web-Content/raft-medium-directories.txt \
  -e .php,.phtml,.php5,.bak,.old -ac -mc 200,204,301,302,307,401,403,405 \
  -t 20 -rate 30 -p 0.1 -H "User-Agent: bugbounty-<handle>" -o ffuf_content.json -of json
```
`-e` extensions chosen for the detected stack (here PHP). `-ac` auto-calibrates the soft-404. `-mc` *keeps* forbidden codes. `-t/-rate/-p` = polite. `-of json` for §6 parsing.

### §7.2 — Content discovery (dirsearch, equivalent, batteries-included)
```bash
dirsearch -u https://target.example/ -e php,bak,old,json,txt --random-agent \
  -t 20 --max-rate 30 --delay 0.1 -x 429,503 \
  -i 200,204,301,302,307,401,403,405 --format json -o dirsearch.json
```
`-x 429,503` backs off on throttling, `-i` includes (keeps) the forbidden codes, `--max-rate/--delay` polite. dirsearch auto-handles extension tampering + 4xx reporting.

### §7.3 — Parameter discovery (ffuf, `FUZZ` in the param name)
```bash
# GET params — diff against the no-param baseline size, keep what changes the response
ffuf -u "https://target.example/api/item?FUZZ=test" -w $SL/Discovery/Web-Content/burp-parameter-names.txt \
  -ac -mc all -fs <baseline_size> -t 20 -rate 30 -H "User-Agent: bugbounty-<handle>"
```
Param fuzzing is a *diff* game: a param that "exists" changes status/size/words. `-fs <baseline>` hides the unchanged responses. For POST: `-X POST -d "FUZZ=test" -H "Content-Type: application/x-www-form-urlencoded"`. Heavy/non-reflected params → reach for `x8` or `arjun`.

### §7.4 — Virtual-host discovery (`Host: FUZZ`)
```bash
ffuf -u https://target.example/ -H "Host: FUZZ.target.example" \
  -w $SL/Discovery/DNS/subdomains-top1million-20000.txt \
  -ac -fs <baseline_size> -t 20 -rate 30 -H "User-Agent: bugbounty-<handle>"
```
Finds apps served by Host-routing on the same IP that DNS doesn't show. Filter the default-vhost size with `-fs`; a different size = a distinct app. If you just want *DNS* subdomains, passive `subfinder -d target.example` is quieter and often enough.

### §7.5 — Recursion (feroxbuster, depth-limited)
```bash
feroxbuster -u https://target.example/ -w $SL/Discovery/Web-Content/raft-medium-directories.txt \
  -x php,json --depth 2 --scan-limit 4 --rate-limit 30 --random-agent \
  -s 200,204,301,302,307,401,403,405 -o ferox.txt
```
`--depth 2` caps recursion (unbounded recursion wastes budget *and* hammers the target). `--scan-limit 4` caps concurrent recursive scans. `-s` keeps forbidden codes. feroxbuster auto-extracts links from responses to seed deeper.

### §7.6 — API enumeration (kiterunner with route lists)
```bash
kr scan https://target.example -w ~/routes-large.kite \
  -x 20 --max-connection-per-host 10 -H "User-Agent: bugbounty-<handle>"   # -w = path to your kiterunner .kite routes file
# or ffuf over version prefixes + a route list (clusterbomb across two files):
printf '%s\n' v1 v2 api api/v1 api/v2 internal > versions.txt
ffuf -u https://target.example/VER/FUZZ -w versions.txt:VER -w api_routes.txt:FUZZ \
  -mode clusterbomb -ac -mc all -t 20 -rate 30 -p 0.1 -H "User-Agent: bugbounty-<handle>"
```
kiterunner is built for APIs (it knows REST verbs + content-types). Always pair API discovery with the **method matrix** (§7.7) — half of API access-control bugs are "GET is denied, POST/PUT is not."

### §7.7 — HTTP-method fuzzing (`-X FUZZ`) — first-class mode
```bash
ffuf -u https://target.example/api/user/1 -X FUZZ -w methods.txt \
  -mc all -t 10 -rate 20 -H "User-Agent: bugbounty-<handle>" -o methods.json -of json
# methods.txt: GET POST PUT DELETE PATCH OPTIONS HEAD TRACE CONNECT FOO PURGE PROPFIND (one per line)
```
Fuzz the **method itself** against every interesting endpoint. Read the diff: a `403` on `GET` that returns `200` on `POST`/`PUT` = method-based access-control bypass; a working `PUT`/`DELETE` = unintended write/delete; a verbose `OPTIONS` leaks the `Allow` header. **Always read `Allow` and `Access-Control-Allow-Methods`.** Bulk version: `scripts/method_matrix.sh urls.txt` tabulates status+length per method and flags non-GET successes. Verb semantics → `references/http-methods.md`.

### §7.8 — Forbidden / 403 bypass (path + header tricks on a *known-gated* path)
```bash
# fastest reliable path: the encoded path+header set with body-diff (flags only real bypasses)
scripts/try_403_bypass.sh https://target.example/admin
# or fuzz a self-generated path-normalization set (no standard SecLists file for this):
printf '%s\n' '/' '/.' '/./' '//' '/%2e/' '%20' '%09' '..;/' ';/' '.json' ';.css' '~' > 403paths.txt
ffuf -u https://target.example/adminFUZZ -w 403paths.txt \
  -mc all -t 10 -rate 20 -H "User-Agent: bugbounty-<handle>"
# header overrides (one-offs)
for h in "X-Original-URL: /admin" "X-Rewrite-URL: /admin" "X-Forwarded-For: 127.0.0.1" \
         "X-Custom-IP-Authorization: 127.0.0.1"; do
  curl -sk -o /dev/null -w "%{http_code} %{size_download}  [$h]\n" -H "$h" https://target.example/admin
done
```
**Compare body length/hash, not just status** — see §4. `scripts/try_403_bypass.sh https://target.example/admin` runs the full path+header set and flags only responses whose *body* differs from the baseline `403`. Use `nomore403`/`byp4xx` for a packaged runner. This is access-control *testing*: confirm the misconfig, capture the diff, report it — do not pivot into the protected app beyond minimal proof.

### §7.9 — Value / diff fuzz on a *known* param (IDOR / auth-bypass *signal*)
```bash
ffuf -u "https://target.example/api/order?id=FUZZ" -w ids.txt \
  -ac -mc all -mr "order_total|customer" -t 10 -rate 20 -H "User-Agent: bugbounty-<handle>"
```
Feed candidate values into a *known* param and **diff the responses** to surface signal (an other-user object returning `200` with real data, an auth check that flips on a value). `-mr` matches a response-body regex that marks "real object returned". This detects the *signal* — you then confirm impact manually with controlled accounts. Not a spray; small, deliberate value sets.

### §7.10 — Recon-fed fuzzing pass (chain katana / gau / jsluice output)
```bash
# 1) paths from crawl + passive archives
cat katana.txt gau.txt | unfurl paths | sort -u > custom_paths.txt
# 2) endpoints/params hidden in JS bundles
katana -u https://target.example -jc -silent | grep -Ei '\.js$' | while read -r u; do curl -s "$u"; done > bundles.js
jsluice urls -i bundles.js | jq -r .url | unfurl paths >> custom_paths.txt
sort -u custom_paths.txt -o custom_paths.txt
# 3) fuzz the app's OWN surface (highest hit-rate) — forbidden codes kept, polite caps
ffuf -u https://target.example/FUZZ -w custom_paths.txt -ac \
  -mc 200,204,301,302,307,401,403,405 -t 20 -rate 30 -p 0.1 \
  -H "User-Agent: bugbounty-<handle>" -o ffuf_recon.json -of json
```
Recon-derived lists find *their* routes, not the internet's — the highest-hit-rate pass you can run. `scripts/build_tech_wordlist.sh <url>` automates the crawl+merge. The §0 scope gate and §5 rate caps still apply — this pass hits the target like any other.

---

## Reference index (load on demand)

- `references/ffuf-flags.md` — ffuf flag cheatsheet + filtering/matching recipes, dirsearch-equivalent flags side-by-side.
- `references/wordlists.md` — list catalog, tech→extension/list map, method wordlist + 403-bypass list locations.
- `references/filtering-recipes.md` — soft-404, wildcard, high length-variance, WAF-noise recipes.
- `references/forbidden-bypass.md` — full 401/403 bypass playbook + real-vs-false-positive method.
- `references/http-methods.md` — verb capabilities, `Allow`/CORS-methods reading, method→risk map.

## Bundled scripts

- `scripts/parse_ffuf_json.py <out.json>` — ffuf/dirsearch/ferox JSON → deduped URL list + status/size summary.
- `scripts/build_tech_wordlist.sh <url>` — fingerprint a target, assemble a tech-aware wordlist + extensions.
- `scripts/gen_recursion_targets.py <hits.json>` — hit list → depth-limited recursion seed set.
- `scripts/method_matrix.sh <urls.txt>` — fire all HTTP methods at each URL, tabulate status/length, flag method-bypass.
- `scripts/try_403_bypass.sh <url>` — run path+header bypass set against a 403, flag body-different responses.

> Scripts hold the deterministic grunt-work and bake in polite rate defaults; judgment (scope, what's worth probing, is-it-a-real-bypass) stays here in SKILL.md.
