#!/usr/bin/env bash
# build_tech_wordlist.sh — fingerprint a target, choose stack-appropriate
# extensions, and assemble a tech-aware wordlist (recon-derived paths + a
# matching SecLists base). Recon-derived paths from the app itself beat any
# generic list, so this merges both.
#
# Usage: build_tech_wordlist.sh https://target.example [outdir]
#
# SCOPE: only run against hosts the program authorizes. Crawling (katana/gau)
# touches the target — keep it polite; this stays read-only (discovery only).
set -euo pipefail

URL="${1:-}"; OUT="${2:-./wl_$(echo "${1:-x}" | sed 's#https\?://##;s#[/:].*##')}"
UA="${WF_UA:-bugbounty-research}"
SL="${SECLISTS:-/usr/share/seclists}"
[ -z "$URL" ] && { echo "usage: $0 https://target [outdir]"; exit 1; }
mkdir -p "$OUT"
echo "[*] target=$URL  out=$OUT  seclists=$SL"

# --- 1. fingerprint -----------------------------------------------------------
FP=""
if command -v httpx >/dev/null 2>&1; then
  FP=$(echo "$URL" | httpx -silent -td -server -title 2>/dev/null || true)
elif command -v whatweb >/dev/null 2>&1; then
  FP=$(whatweb --no-errors -a 1 "$URL" 2>/dev/null || true)
else
  FP=$(curl -sk -A "$UA" -D - "$URL" -o /dev/null 2>/dev/null | tr -d '\r' | grep -iE '^(server|x-powered-by|x-aspnet-version|set-cookie):' || true)
fi
echo "[*] fingerprint: ${FP:-<none>}"
LFP=$(printf '%s' "$FP" | tr 'A-Z' 'a-z')

# --- 2. tech -> extensions ----------------------------------------------------
EXT="html,txt,bak,old,zip,json"   # always-useful baseline
TECHLISTS=()
case "$LFP" in
  *php*|*wordpress*|*laravel*|*drupal*|*joomla*) EXT="php,phtml,php5,bak,old,inc,txt,zip,json"
       TECHLISTS+=("$SL/Discovery/Web-Content/CMS/wordpress.fuzz.txt" "$SL/Discovery/Web-Content/common.txt");;
  *iis*|*asp.net*|*aspnet*|*microsoft*) EXT="aspx,asmx,ashx,asp,config,txt,bak,zip"
       TECHLISTS+=("$SL/Discovery/Web-Content/IIS.fuzz.txt");;
  *tomcat*|*java*|*jsessionid*|*spring*) EXT="jsp,jspx,do,action,txt,bak,zip"
       TECHLISTS+=("$SL/Discovery/Web-Content/spring-boot.txt");;
  *express*|*node*) EXT="json,txt,js,map"            ;;  # mostly routes -> rely on recon-derived
  *django*|*flask*|*python*|*gunicorn*) EXT="py,json,txt,bak"
       TECHLISTS+=("$SL/Discovery/Web-Content/Django.fuzz.txt");;
  *) echo "[!] stack unknown — using generic baseline extensions";;
esac
echo "[*] extensions: $EXT"
echo "$EXT" > "$OUT/extensions.txt"

# --- 3. recon-derived paths (best signal) ------------------------------------
: > "$OUT/recon_paths.txt"
if command -v katana >/dev/null 2>&1; then
  echo "[*] katana crawl (depth 2, polite)..."
  katana -u "$URL" -jc -d 2 -c 5 -rl 30 -silent -H "User-Agent: $UA" 2>/dev/null \
    | sed -E 's#https?://[^/]+##' >> "$OUT/recon_paths.txt" || true
fi
if command -v gau >/dev/null 2>&1; then
  echo "[*] gau (passive archives)..."
  host=$(echo "$URL" | sed 's#https\?://##;s#[/:].*##')
  gau --subs "$host" 2>/dev/null | sed -E 's#https?://[^/]+##' | sed -E 's/\?.*$//' >> "$OUT/recon_paths.txt" || true
fi
# strip query/leading slash, keep path words
sed -E 's#^/##; s/\?.*$//' "$OUT/recon_paths.txt" | grep -vE '^\s*$' | sort -u > "$OUT/recon_paths.clean" || true

# --- 4. merge: recon-derived first, then base + tech lists --------------------
BASE="$SL/Discovery/Web-Content/raft-medium-directories.txt"
{ cat "$OUT/recon_paths.clean" 2>/dev/null
  [ -f "$BASE" ] && cat "$BASE"
  for l in "${TECHLISTS[@]}"; do [ -f "$l" ] && cat "$l"; done
} | sed -E 's#^/##' | grep -vE '^\s*$|^#' | sort -u > "$OUT/wordlist.txt"

echo "[+] wrote $OUT/wordlist.txt ($(wc -l < "$OUT/wordlist.txt") entries)"
echo "[+] next:"
echo "    ffuf -u $URL/FUZZ -w $OUT/wordlist.txt -e $EXT -ac \\"
echo "         -mc 200,204,301,302,307,401,403,405 -t 20 -rate 30 -p 0.1 \\"
echo "         -H \"User-Agent: $UA\" -o $OUT/ffuf.json -of json"
