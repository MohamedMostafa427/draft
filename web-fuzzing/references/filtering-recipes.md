# Filtering recipes — turning noise into signal

The fuzzer is only as good as your baseline. These recipes handle the four ways a target lies to you.

## 1. Soft-404 / "site returns 200 for everything"
The app serves a styled "not found" page with HTTP `200`. Every word "hits". Fix:
1. **Auto-calibrate:** `-ac` (ffuf sends decoys, learns the soft-404, filters it).
2. **Manual baseline if `-ac` underperforms:**
   ```bash
   B=$(curl -s "https://t/zzz-not-real-9f2x" | wc -c)        # baseline byte size
   ffuf -u https://t/FUZZ -w list -mc all -fs "$B" -t 20 -rate 30
   ```
3. **Word/line baseline** when size jitters (timestamps, CSRF tokens): use `-fw`/`-fl` instead of `-fs`.
4. Keep `-mc all` so you still *see* the real `403`/`401` that survive the size filter.

## 2. Wildcard DNS / wildcard vhost
Every subdomain or vhost resolves/answers identically. For vhost fuzzing, baseline the default response:
```bash
B=$(curl -s -H "Host: definitely-not-real.t" https://t/ | wc -c)
ffuf -u https://t/ -H "Host: FUZZ.t" -w dns_list -mc all -fs "$B" -ac
```
A vhost whose size ≠ baseline is a distinct app. For DNS, validate brute hits actually resolve (`dnsx`/`puredns resolve`) before trusting them.

## 3. High length-variance (dynamic pages)
Response size swings because of timestamps, view counts, ads, CSRF nonces. Size filtering becomes useless.
- Switch to **word or line count** (`-fw`/`-fl`) — usually far more stable than bytes.
- Or **regex match** the thing that marks a true hit (`-mr 'X-Powered|<title>Admin|"id":'`) and ignore size entirely.
- Or **status + redirect** only: `-mc 301,302,307,401,403` and read `Location`.

## 4. WAF / rate-limit noise
Symptoms: sudden uniform `403`/`406`/`429`/`503`, Cloudflare/Akamai challenge HTML, or every request same size.
- **Confirm it's the WAF, not the app:** does a normal browser request still work? Is the block page identical across paths (hash it)?
- **Back off — don't grind:** lower `-rate`/`-t`, raise `-p`, switch to a smaller list. `dirsearch -x 429,503` / `ffuf -se` to stop on the tarpit.
- **Identify + slow:** required `User-Agent`, fewer threads. If the program forbids scanners, **stop** — manual only.
- **Distinguish WAF-403 from app-403:** a WAF blocks *the request shape* (uniform deny page); an app `403` guards *a specific resource* (the body/length differs per path). Only the app-`403` is a bypass candidate (`references/forbidden-bypass.md`). Hash the bodies — identical = WAF noise, different = real gate.

## Quick decision flow
```
hits look like everything? ──► calibrate (-ac) + size/word baseline
 still noisy? ──► page dynamic? ──► switch -fs → -fw/-fl, or -mr regex
 uniform 403/429 appeared? ──► WAF/ratelimit ──► back off, smaller list, hash deny page
 real 401/403 survived filters? ──► KEEP IT ──► forbidden-bypass.md
```

> Golden rule restated: filter by **size/words/lines** to kill soft-404 noise; **never** filter by *forbidden status code*. The `403`s that survive your size filter are the job.
