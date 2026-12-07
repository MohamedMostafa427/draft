# HTTP-method fuzzing — what each verb reveals, and the risk map

Fuzzing the **method** against a known endpoint is one of the cheapest paths to a broken-access-control finding: access control is frequently wired per-verb, so a `GET` that's denied may be wide open on `POST`/`PUT`/`PATCH`.

## Always read these two response headers
- **`Allow:`** — returned with `405 Method Not Allowed` and on `OPTIONS`. Lists the methods the endpoint accepts. An `Allow: GET, POST, PUT, DELETE` on a resource you can only "view" in the UI is a lead.
- **`Access-Control-Allow-Methods:`** — CORS preflight (`OPTIONS`) response. Over-permissive methods + a permissive `Access-Control-Allow-Origin` (esp. with credentials) is its own finding and tells you what the API expects.

```bash
curl -sk -X OPTIONS https://t/api/user/1 -D - -o /dev/null | grep -i '^allow\|access-control-allow-methods'
```

## Verb → what it can reveal / risk map
| Method | Reveals / risk |
|---|---|
| `GET` | baseline read. The control to diff every other verb against. |
| `POST` | create/submit. A `GET 403` → `POST 200` = method-based authz bypass; may create state. |
| `PUT` | **write/replace.** Can mean arbitrary file/object write (upload-via-PUT) or unintended record update. High value. |
| `DELETE` | **destroy.** Test *read-only of intent* — confirm it's accepted (status/`Allow`), do **not** actually delete real data; demonstrate on an owned/throwaway object only. |
| `PATCH` | partial update / mass-assignment surface. |
| `HEAD` | like GET without body; sometimes skips auth filters that only guard GET → status leak. |
| `OPTIONS` | enumerates `Allow`/CORS methods; often unauthenticated → free recon. |
| `TRACE` | **XST** (Cross-Site Tracing) — reflects request incl. headers/cookies; flag if enabled. |
| `CONNECT` | proxy tunneling — should be off on app servers; on = misconfig. |
| `PROPFIND`/`PROPPATCH`/`MKCOL`/`COPY`/`MOVE`/`LOCK` | **WebDAV** enabled — often means writable paths / source disclosure. |
| `PURGE` | cache-server (Varnish/Squid) cache purge — unauth `PURGE` = cache manipulation. |
| arbitrary verb (`FOO`) | servers that treat unknown verbs as `GET` can bypass method-based WAF/authz rules. |

## How to read the matrix
1. Pick interesting endpoints (from discovery + API enumeration): object IDs, `/admin/*`, write-looking routes.
2. Fire every method, **tabulate status + body length per method** (`scripts/method_matrix.sh urls.txt`).
3. Flag:
   - any non-GET that **succeeds (2xx/3xx) where GET is 401/403** → access-control bypass candidate;
   - `PUT`/`DELETE`/`PATCH` returning 2xx/`405-with-Allow` → write/delete surface;
   - `TRACE 200` → XST; `PROPFIND 207` → WebDAV; `PURGE 200` → cache control;
   - `OPTIONS` with a fat `Allow`/`Access-Control-Allow-Methods`.
4. Confirm impact manually with **controlled/owned objects** — never demonstrate `DELETE`/`PUT` against real user or production data; prove the capability minimally, then report.

## Safe-rate note
The method matrix is N_methods × N_urls requests — still apply polite pacing (the script sleeps between requests and sends an identifying UA). Skip obviously destructive verbs against endpoints you don't own; for those, reason from the `Allow` header instead of firing `DELETE`.
