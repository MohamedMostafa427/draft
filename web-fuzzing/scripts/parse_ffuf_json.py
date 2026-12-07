#!/usr/bin/env python3
"""parse_ffuf_json.py — normalize ffuf / dirsearch / feroxbuster JSON into a
clean, deduped URL list + a status/size summary.

Usage:
    parse_ffuf_json.py out.json [--codes 200,301,403] [--urls-only] [--min-size N]

- Accepts ffuf (`-of json`), dirsearch (`--format json`), and feroxbuster
  (`--json`, NDJSON) output; auto-detects the shape.
- Prints the deduped URL list to stdout (pipe into the next stage), and a
  summary table to stderr (so `... | sort -u` still works on stdout).
"""
import sys, json, argparse
from collections import Counter, defaultdict


def load_records(path):
    raw = open(path, "r", errors="replace").read().strip()
    recs = []
    # Try a single JSON document first (ffuf / dirsearch)
    try:
        doc = json.loads(raw)
        results = doc.get("results", doc) if isinstance(doc, dict) else doc
        if isinstance(results, list):
            for r in results:
                recs.append(norm(r))
            return [r for r in recs if r]
    except json.JSONDecodeError:
        pass
    # Fall back to NDJSON (feroxbuster)
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(r, dict) and r.get("type") in (None, "response"):
            n = norm(r)
            if n:
                recs.append(n)
    return recs


def norm(r):
    """Map a record from any of the three tools to (url, status, size, redirect)."""
    if not isinstance(r, dict):
        return None
    url = r.get("url") or r.get("path") or ""
    status = r.get("status") or r.get("status_code") or 0
    size = (r.get("length") if r.get("length") is not None else
            r.get("content-length") if r.get("content-length") is not None else
            r.get("content_length") if r.get("content_length") is not None else
            r.get("size", 0))
    redirect = r.get("redirectlocation") or r.get("redirect") or r.get("location") or ""
    if not url:
        return None
    try:
        status = int(status)
    except (ValueError, TypeError):
        status = 0
    try:
        size = int(size)
    except (ValueError, TypeError):
        size = 0
    return {"url": url, "status": status, "size": size, "redirect": redirect}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--codes", help="comma list of status codes to keep (default: all)")
    ap.add_argument("--urls-only", action="store_true", help="suppress the summary on stderr")
    ap.add_argument("--min-size", type=int, default=-1, help="drop hits smaller than N bytes")
    a = ap.parse_args()

    recs = load_records(a.file)
    if not recs:
        sys.stderr.write("no parseable records found\n")
        sys.exit(1)

    keep = set(int(c) for c in a.codes.split(",")) if a.codes else None
    by_status = Counter()
    by_status_size = defaultdict(Counter)
    seen, urls = set(), []
    for r in recs:
        if keep and r["status"] not in keep:
            continue
        if a.min_size >= 0 and r["size"] < a.min_size:
            continue
        by_status[r["status"]] += 1
        by_status_size[r["status"]][r["size"]] += 1
        if r["url"] not in seen:
            seen.add(r["url"])
            urls.append(r)

    for r in sorted(urls, key=lambda x: (x["status"], x["url"])):
        print(r["url"])

    if not a.urls_only:
        e = sys.stderr
        e.write("\n== summary (%d unique hits) ==\n" % len(urls))
        # forbidden/auth codes first — they are the signal
        order = sorted(by_status, key=lambda s: (0 if s in (401, 403, 405) else 1, s))
        for s in order:
            tag = "  <-- gated, probe it" if s in (401, 403, 405) else ""
            e.write("  %3d : %4d hits%s\n" % (s, by_status[s], tag))
        # warn if a single size dominates a 200 bucket (soft-404 smell)
        if 200 in by_status_size:
            top_size, n = by_status_size[200].most_common(1)[0]
            if n > 5 and n >= 0.6 * by_status[200]:
                e.write("  ! %d of %d 200s share size %d B — likely soft-404, re-run with -fs %d\n"
                        % (n, by_status[200], top_size, top_size))


if __name__ == "__main__":
    main()
