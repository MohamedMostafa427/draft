# ffuf flags + filtering/matching recipes (with dirsearch equivalents)

## Table of contents
- [Core flags](#core)
- [Match vs filter](#matchfilter)
- [Calibration](#calibration)
- [Rate / politeness](#rate)
- [Output](#output)
- [Recipes](#recipes)
- [ffuf ↔ dirsearch flag map](#map)

<a name="core"></a>
## Core flags
| Flag | Meaning |
|---|---|
| `-u URL` | target; `FUZZ` is the injection keyword |
| `-w list.txt` | wordlist; `-w list.txt:KEY` names a custom keyword |
| `-w a.txt:W1 -w b.txt:W2` | multiple wordlists → clusterbomb by default (`-mode clusterbomb|pitchfork`) |
| `-e .php,.bak` | extensions appended to each word |
| `-X METHOD` | HTTP method; use `-X FUZZ` to fuzz the method itself |
| `-d 'data'` | request body (POST); pair with `-H "Content-Type: ..."` |
| `-H 'H: v'` | header (repeatable); `Host: FUZZ` for vhost, `User-Agent` for identity |
| `-replay-proxy http://127.0.0.1:8080` | send only *matched* hits to Burp for review |
| `-recursion -recursion-depth 2` | built-in recursion (prefer feroxbuster for big trees) |

<a name="matchfilter"></a>
## Match (`-m*`) vs filter (`-f*`)
Match = keep only these. Filter = drop these. You usually **match codes** and **filter the soft-404 size**.
| Match | Filter | Dimension |
|---|---|---|
| `-mc 200,403` / `-mc all` | `-fc 404` | status code |
| `-ms 1234` | `-fs 1234` | response size (bytes) |
| `-mw 56` | `-fw 56` | word count |
| `-ml 10` | `-fl 10` | line count |
| `-mr 'regex'` | `-fr 'regex'` | regex over response |
| `-mt <ms>` | `-ft <ms>` | response time (blind-injection signal) |

> **Never** `-fc 401,403,405`. Those are the finding. Keep them: `-mc 200,204,301,302,307,401,403,405,500` or `-mc all` + triage.

<a name="calibration"></a>
## Calibration (the soft-404 killer)
- `-ac` auto-calibrate: ffuf sends decoy requests, learns the baseline, auto-filters it.
- `-acc "<custom>"` add custom calibration strings; `-ach` per-host calibration when fuzzing many hosts.
- Manual baseline: `ffuf ... -u .../zzz-not-real -mc all` once; note size/words → feed as `-fs`/`-fw`.

<a name="rate"></a>
## Rate / politeness
| Flag | Use |
|---|---|
| `-t 20` | concurrent threads (default 40 = often too hot for BB) |
| `-rate 30` | global requests/second cap |
| `-p 0.1` / `-p 0.1-0.3` | per-request delay (fixed or jittered) |
| `-timeout 10` | socket timeout |
| `-maxtime 600` / `-maxtime-job 120` | hard stop overall / per recursion job |
| `-se` | stop on spurious errors (e.g. WAF tarpit) |
Sensitive/prod: `-t 10 -rate 20 -p 0.2`. Back off on `429`/challenge.

<a name="output"></a>
## Output
- `-o out.json -of json` (also `-of csv,md,html,ejson,all`).
- `-or` only write when there are results. `-v` verbose (full URLs + redirect locations).

<a name="recipes"></a>
## Recipes
**Everything-200 site:** `-ac` + filter the homepage size: `-mc all -ac -fs $(curl -s https://t/zzz-x | wc -c)`.
**Keep forbidden, kill noise:** `-mc 200,301,302,401,403,405 -fs 0` (drop empty) `-ac`.
**Param diff:** `-mc all -fs <no-param-baseline>` so only response-changing params surface.
**Blind/time signal:** `-mt 5000` to catch responses slower than 5s (injection candidate).
**Send hits to Burp:** add `-replay-proxy http://127.0.0.1:8080` — only matches get proxied, keeps Burp clean.

<a name="map"></a>
## ffuf ↔ dirsearch ↔ feroxbuster flag map
| Intent | ffuf | dirsearch | feroxbuster |
|---|---|---|---|
| wordlist | `-w list` | `-w list` | `-w list` |
| extensions | `-e .php,.bak` | `-e php,bak` | `-x php,bak` |
| include/keep codes | `-mc 200,403` | `-i 200,403` | `-s 200,403` |
| exclude codes | `-fc 404` | `-x 404` (exclude-status) | `-C 404` |
| threads | `-t 20` | `-t 20` | `-t 20` |
| rate cap | `-rate 30` | `--max-rate 30` | `--rate-limit 30` |
| delay | `-p 0.1` | `--delay 0.1` | *(use --rate-limit)* |
| recursion | `-recursion -recursion-depth N` | `-r -R N` | `--depth N` (on by default) |
| user-agent | `-H "User-Agent: x"` | `--user-agent x` / `--random-agent` | `-a x` / `--random-agent` |
| json out | `-o f -of json` | `--format json -o f` | `--json -o f` |
| filter by size | `-fs N` | `--exclude-sizes Nb` | `-S N` (filter size) |
| proxy | `-x http://...` / `-replay-proxy` | `--proxy http://...` | `-p http://...` |

> Note `dirsearch -x` = exclude-status, but `ffuf -x` = proxy and `feroxbuster -x` = extensions. Same letter, different meaning — read the right column.
