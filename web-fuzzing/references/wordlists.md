# Wordlists — catalog, tech map, and the special-purpose lists

Assume SecLists at `$SL=/usr/share/seclists` (apt `seclists`, or clone `danielmiessler/SecLists`). Assetnote lists at `wordlists.assetnote.io`.

## The hierarchy (use in this order)
1. **Recon-derived (best — built from the target itself).** See "Build your own" below.
2. **Tech-aware generic** (after fingerprinting).
3. **Sized generic baselines** (when you know nothing yet).

## Content / directory lists
| List | Path | When |
|---|---|---|
| `common.txt` | `$SL/Discovery/Web-Content/common.txt` | quick smoke test (~4.7k) |
| `raft-medium-directories.txt` | `$SL/Discovery/Web-Content/` | balanced dir pass (default) |
| `raft-medium-files.txt` | `$SL/Discovery/Web-Content/` | files (pair with `-e`) |
| `raft-large-*` | same | deeper pass on a confirmed host |
| `directory-list-2.3-medium.txt` | `$SL/Discovery/Web-Content/` | classic dirbuster |
| assetnote `httparchive_directories_1m` | assetnote | breadth from real web data |
| `.bak`/backup list | assetnote `httparchive_...` + custom `.bak/.old/~/.swp` | backup/source leak hunting |

## High-value targeted files (always include)
`.git/HEAD`, `.git/config`, `.env`, `.DS_Store`, `.svn/entries`, `config.php.bak`, `wp-config.php.bak`, `composer.json`, `package.json`, `.well-known/security.txt`, `swagger.json`, `openapi.json`, `/api-docs`, `/actuator`, `/server-status`, `robots.txt`, `sitemap.xml`, `phpinfo.php`, `.htaccess`, `web.config`, `Dockerfile`, `docker-compose.yml`. (SecLists `Discovery/Web-Content/{Common-DB-Backups,...}`.)

## Parameter lists
| List | Path | Use |
|---|---|---|
| `burp-parameter-names.txt` | `$SL/Discovery/Web-Content/` | GET/POST param discovery |
| assetnote `parameters_top_1m` | assetnote | deep param mining |
| (tool) `x8` / `arjun` builtin | — | non-reflected params, smart diff |

## DNS / vhost lists
| List | Path |
|---|---|
| `subdomains-top1million-20000.txt` | `$SL/Discovery/DNS/` (vhost fuzz + subdomain brute) |
| `subdomains-top1million-110000.txt` | `$SL/Discovery/DNS/` (deeper) |
> Passive first: `subfinder -d t` / `amass` is quieter than vhost brute when you only need DNS names.

## Tech → extension + path-list map (fingerprint with `httpx -td` / `whatweb` first)
| Stack signal | Extensions (`-e`) | Add these path lists |
|---|---|---|
| PHP (`X-Powered-By: PHP`, `.php`) | `.php,.phtml,.php5,.bak,.old` | `CMS/wordpress`, `CMS/drupal`, `CMS/joomla` |
| ASP.NET / IIS (`Server: Microsoft-IIS`) | `.aspx,.asmx,.ashx,.asp,.config` | `Web-Content/IIS.fuzz.txt`, `web.config` |
| Java (`JSESSIONID`, Tomcat) | `.jsp,.jspx,.do,.action` | `Web-Content/spring-boot.txt`, `/actuator` |
| Node/Express (`X-Powered-By: Express`) | *(routes, few ext)* | recon-derived from JS bundles |
| Python (Django/Flask) | *(routes)* | `Web-Content/Django.txt`, `/admin`, `/static` |
| Ruby on Rails | *(routes)* | `Web-Content/RailsGoat...`, `/rails/info` |
| Generic API (JSON 401s) | `.json` | kiterunner `routes-*.kite`, `api/v1` prefixes |

Fuzzing the wrong extensions (`.php` on IIS) is wasted requests + extra noise. Fingerprint, then choose.

## Special-purpose lists used by this skill
- **HTTP method wordlist** (`methods.txt`, §7.7) — create it:
  ```
  printf '%s\n' GET POST PUT DELETE PATCH OPTIONS HEAD TRACE CONNECT FOO PURGE PROPFIND PROPPATCH MKCOL COPY MOVE LOCK UNLOCK > methods.txt
  ```
- **403-bypass path list** (`403-bypass-paths.txt`, §7.8) — SecLists has `Discovery/Web-Content/` bypass snippets; or generate the path-normalization set (see `references/forbidden-bypass.md`, which `scripts/try_403_bypass.sh` encodes).

## Build your own (recon-derived) — beats every generic list
```bash
# URLs from crawl + archives, paths only
katana -u https://t -jc -d 2 -silent | tee katana.txt
gau --subs t | tee gau.txt
cat katana.txt gau.txt | unfurl paths | sort -u > custom_paths.txt
# endpoints + params from JS bundles
katana -u https://t -jc -silent | grep -Ei '\.js(\?|$)' | while read u; do curl -s "$u"; done > bundles.js
jsluice urls -i bundles.js | jq -r .url | unfurl paths >> custom_paths.txt
jsluice query -i bundles.js | jq -r '.url' >> custom_paths.txt
sort -u custom_paths.txt -o custom_paths.txt
# now fuzz with the app's own routes:
ffuf -u https://t/FUZZ -w custom_paths.txt -ac -mc 200,301,302,401,403,405 -t 20 -rate 30
```
`scripts/build_tech_wordlist.sh <url>` automates fingerprint → extension pick → merge of recon-derived + tech list.
