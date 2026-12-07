#!/usr/bin/env python3
"""gen_recursion_targets.py — turn a fuzz hit list into the next, depth-limited
recursion seed set (so you walk the tree deliberately instead of letting a
fuzzer recurse unbounded and hammer the target).

Usage:
    gen_recursion_targets.py hits.json [--depth 2] [--codes 200,301,302,401,403] [--base https://t]

- Reuses the same multi-tool JSON parsing as parse_ffuf_json.py.
- Emits directory-like hits (recursable codes) as `<dir>/FUZZ` seeds, deduped,
  capped at --depth path segments below the base so you don't spider forever.
- 401/403 dirs ARE included by default: a gated directory often still has
  enumerable children worth a (polite) deeper pass.
"""
import sys, json, argparse
from urllib.parse import urlsplit


def load_records(path):
    raw = open(path, "r", errors="replace").read().strip()
    out = []
    try:
        doc = json.loads(raw)
        results = doc.get("results", doc) if isinstance(doc, dict) else doc
        if isinstance(results, list):
            return [n for n in (norm(r) for r in results) if n]
    except json.JSONDecodeError:
        pass
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        n = norm(r)
        if n:
            out.append(n)
    return out


def norm(r):
    if not isinstance(r, dict):
        return None
    url = r.get("url") or r.get("path") or ""
    status = r.get("status") or r.get("status_code") or 0
    redirect = r.get("redirectlocation") or r.get("redirect") or r.get("location") or ""
    if not url:
        return None
    try:
        status = int(status)
    except (ValueError, TypeError):
        status = 0
    return {"url": url, "status": status, "redirect": redirect}


def is_dir(rec):
    """A hit is a recursion seed if it looks like a directory."""
    u = rec["url"]
    if u.endswith("/"):
        return True
    # a 301/302 to <same>+'/' is the classic 'directory' signal
    if rec["status"] in (301, 302) and rec["redirect"].rstrip("/") == u.rstrip("/"):
        return True
    # no file extension in the last segment -> treat as dir-ish
    last = urlsplit(u).path.rstrip("/").split("/")[-1]
    return "." not in last and last != ""


def depth_of(url, base):
    p = urlsplit(url).path.strip("/")
    bp = urlsplit(base).path.strip("/") if base else ""
    segs = [s for s in p.split("/") if s]
    bsegs = [s for s in bp.split("/") if s] if bp else []
    return max(0, len(segs) - len(bsegs))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--depth", type=int, default=2, help="max path depth below base to seed (default 2)")
    ap.add_argument("--codes", default="200,204,301,302,307,401,403",
                    help="statuses eligible to recurse")
    ap.add_argument("--base", default="", help="base URL for depth counting")
    a = ap.parse_args()

    keep = set(int(c) for c in a.codes.split(","))
    seeds, seen = [], set()
    for r in load_records(a.file):
        if r["status"] not in keep or not is_dir(r):
            continue
        if depth_of(r["url"], a.base) >= a.depth:
            continue
        seed = r["url"].rstrip("/") + "/FUZZ"
        if seed not in seen:
            seen.add(seed)
            seeds.append(seed)

    for s in sorted(seeds):
        print(s)
    sys.stderr.write("\n%d recursion seed(s) at depth<%d. Feed with e.g.:\n"
                     "  while read u; do ffuf -u \"$u\" -w list -ac -mc 200,301,401,403 -t 15 -rate 25 -p 0.1; done < seeds.txt\n"
                     % (len(seeds), a.depth))


if __name__ == "__main__":
    main()
