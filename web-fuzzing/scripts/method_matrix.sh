#!/usr/bin/env bash
# method_matrix.sh — fire HTTP methods at each URL in a list and tabulate
# status + body length per method, to spot method-based access-control bypass
# (a 403 on GET that succeeds on POST/PUT), writable verbs, TRACE/WebDAV, etc.
#
# Usage: method_matrix.sh urls.txt [--destructive] [--ua "UA"] [--delay 0.3]
#
# SAFETY: by default the SAFE method set is used (no real PUT/DELETE), because
# firing PUT/DELETE at endpoints you don't own can mutate/destroy real data.
# Pass --destructive ONLY against owned/throwaway objects on an authorized
# target. For other endpoints, reason from the Allow/OPTIONS header instead.
set -euo pipefail

URLS="${1:-}"; shift || true
UA="bugbounty-research"; DELAY="0.3"; DESTRUCTIVE=0
while [ $# -gt 0 ]; do case "$1" in
  --destructive) DESTRUCTIVE=1;;
  --ua) UA="$2"; shift;;
  --delay) DELAY="$2"; shift;;
  *) echo "unknown arg: $1"; exit 1;;
esac; shift; done
[ -z "$URLS" ] || [ ! -f "$URLS" ] && { echo "usage: $0 urls.txt [--destructive] [--ua UA] [--delay 0.3]"; exit 1; }

SAFE=(GET POST HEAD OPTIONS PATCH TRACE PROPFIND PURGE FOO)
DESTR=(PUT DELETE COPY MOVE MKCOL)
METHODS=("${SAFE[@]}")
[ "$DESTRUCTIVE" = "1" ] && { METHODS+=("${DESTR[@]}"); echo "[!] DESTRUCTIVE verbs enabled — owned/throwaway objects only."; }

probe() { # $1=method $2=url -> "STATUS SIZE"
  curl -sk -m 12 -A "$UA" -X "$1" -o /dev/null \
    -w "%{http_code} %{size_download}" "$2" 2>/dev/null || echo "ERR 0"
}

while IFS= read -r url; do
  [ -z "$url" ] && continue
  echo "=== $url ==="
  # baseline GET
  read -r g_status g_size <<<"$(probe GET "$url")"; sleep "$DELAY"
  # Allow header from OPTIONS
  allow=$(curl -sk -m 12 -A "$UA" -X OPTIONS -D - -o /dev/null "$url" 2>/dev/null | tr -d '\r' | grep -i '^allow:' | cut -d' ' -f2- || true)
  acam=$(curl -sk -m 12 -A "$UA" -X OPTIONS -D - -o /dev/null "$url" 2>/dev/null | tr -d '\r' | grep -i '^access-control-allow-methods:' | cut -d' ' -f2- || true)
  sleep "$DELAY"
  printf "  %-9s %-6s %-8s\n" "METHOD" "CODE" "SIZE"
  printf "  %-9s %-6s %-8s  (baseline)\n" "GET" "$g_status" "$g_size"
  for m in "${METHODS[@]}"; do
    [ "$m" = "GET" ] && continue
    read -r st sz <<<"$(probe "$m" "$url")"
    flag=""
    # method-bypass: GET gated but this verb succeeds
    if [[ "$g_status" =~ ^(401|403)$ ]] && [[ "$st" =~ ^(200|201|204|301|302|307)$ ]]; then flag="  <== BYPASS? (GET=$g_status)"; fi
    case "$m" in
      TRACE)    [ "$st" = "200" ] && flag="  <== TRACE enabled (XST)";;
      PROPFIND) [[ "$st" =~ ^(207|200)$ ]] && flag="  <== WebDAV";;
      PURGE)    [ "$st" = "200" ] && flag="  <== cache PURGE allowed";;
      PUT|DELETE|MKCOL|COPY|MOVE) [[ "$st" =~ ^(200|201|204)$ ]] && flag="  <== WRITE/DELETE accepted";;
    esac
    printf "  %-9s %-6s %-8s%s\n" "$m" "$st" "$sz" "$flag"
    sleep "$DELAY"
  done
  [ -n "$allow" ] && echo "  Allow: $allow"
  [ -n "$acam" ]  && echo "  Access-Control-Allow-Methods: $acam"
  echo
done < "$URLS"
