---
name: grpc-web
description: gRPC-Web API security. Covers protobuf/gRPC-Web endpoint and method enumeration, broken object- and function-level authorization (BOLA/BFLA), mass assignment on proto messages, server reflection exposure, and CORS misconfiguration on the gRPC-Web gateway. Triggers: application/grpc-web content types, .proto schemas, Envoy/grpc-web proxies, base64 length-prefixed framed bodies. Use when the target exposes gRPC-Web services and you need to fuzz methods and test authorization.
---

# grpc-web — consolidated hunting skill

> **Consolidated skill (card-built).** Folded from the methodology/cards/vuln library; card sources are cited inline. The cards directory under the engagement tree is left intact.

# ═══ Technique cards (folded from methodology/cards/vuln) ═══

_1 technique card folded into this skill:_

- `grpc-web-pentest.md`

## Cards

<!-- card:grpc-web-pentest.md -->
### ▸ gRPC-Web Pentesting
*source: `methodology/cards/vuln/grpc-web-pentest.md`*

# gRPC-Web Pentesting

`pentesting-web/grpc-web-pentest.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/grpc-web-pentest.md)

> gRPC-Web proxies Protobuf RPC over HTTP/1.1/2 in a browser-compatible framing; recovering the schema from JS bundles lets you reach fields/methods the UI omits for mass-assignment/IDOR/auth tests, while CORS, JSON-transcoder and metadata-identity misconfigs on the proxy open cross-site and authorization bypasses.

## Fire when you see (fingerprints)
- Content-Type: application/grpc-web (binary) or application/grpc-web-text (base64)
- Request headers x-grpc-web: 1, x-user-agent: grpc-web-javascript/..., grpc-timeout, grpc-encoding
- Response grpc-status/grpc-message trailers in body frame (first byte MSB 0x80) and Access-Control-Expose-Headers: grpc-status,grpc-message
- URL method paths /<pkg>.<Service>/<Method>
- 5-byte frame prefix (1 flag + 4 length) on messages
- Generated *_grpc_web_pb.js bundle shipped by the app
- Fronting proxy: Envoy grpc_web filter / gRPC-JSON transcoder, Nginx/APISIX gRPC-Web plugin, x-envoy-original-path header


## Detection
- buf curl --protocol grpcweb https://host --list-methods (server reflection, if enabled)
- If reflection off, supply --schema / local .proto
- Decode/inspect captured frames: grpc-coder.py --decode --type grpc-web-text | protoscope
- Scan JS bundle with grpc-scan.py --file main.js to extract endpoints + message field numbers/types
- gRPC-Web Coder Burp extension 'Analyze gRPC-Web Endpoints' reconstructs .proto from (even minified) *_grpc_web_pb.js; split multi-package export at '// ===== file:' markers
- Validate inferred integer types / commented-out unresolved fields against captured traffic before replay


## Exploitation
- Hand-craft requests (binary 5-byte-framed protobuf, or base64 text mode) or use tooling to encode
- Tamper fields / flip flags / inject payloads by decode→edit(protoscope)→encode round-trip
- With recovered schema, buf curl encodes candidate fields the UI never sends → mass-assignment (e.g. isAdmin:true), IDOR (id of owned object), method-authz tests
- Custom-metadata identity test: vary only an agent_id/tenant/role header while keeping same authenticated session, compare access to objects owned by each identity (Woodpecker CI gRPC agent-identity case)
- JSON transcoder: direct HTTP JSON POST to /<pkg>.<Service>/<Method> with application/json — auth/route mismatches common, unmatched paths sometimes forwarded upstream bypassing auth/validation
- Inject XSS payload into a string field (e.g. <script>alert(origin)</script>) for reflected sinks


## Escalation
- Mass-assignment of privileged field → privilege escalation
- Metadata-identity confusion → cross-tenant/cross-identity read or action
- CORS reflect-Origin + ACAC:true → cross-site authenticated gRPC-Web calls
- JSON-transcoder route/auth mismatch → unauthenticated reach of gRPC methods


## Bypasses
- Proxy reflects arbitrary Origin + Access-Control-Allow-Credentials: true → cross-site authed calls
- Transcoder forwards unmatched/unknown paths upstream, occasionally bypassing auth/validation
- Upstream trusting x-envoy-original-path if proxy fails to sanitize
- Force application/grpc-web-text when HTTP/1.1 intermediaries break binary streaming
- Compare gRPC-Web vs native gRPC with same creds/message — possible route-cache/policy divergence (Envoy #5914); confirm actual policy difference, not just format difference


## Payloads
```
buf curl --protocol grpcweb --schema recovered.proto -d '{"id":"owned-object","isAdmin":true}' https://host/pkg.Service/Update
buf curl --protocol grpcweb --schema recovered.proto -H 'Authorization: Bearer LOW_PRIV_TOKEN' -H 'agent_id: other-agent' -d '{"id":"other-agent-object"}' https://host/pkg.Service/Get
curl -i -X OPTIONS https://host/pkg.Service/Method -H 'Origin: https://evil.tld' -H 'Access-Control-Request-Method: POST' -H 'Access-Control-Request-Headers: content-type,x-grpc-web,x-user-agent,grpc-timeout'
curl -i https://host/pkg.svc.v1.Service/Method -H 'Content-Type: application/json' -d '{"field":"value"}' (transcoder)
protoscope decoded edit: 7: {"<script>alert(origin)</script>"}
```


## Tools
- buf curl (--protocol grpcweb/grpc, --schema, --list-methods)
- nxenon grpc-pentest-suite: grpc-coder.py, grpc-scan.py (legacy/python-tools branch), gRPC-Web Coder Burp extension
- protoscope
- Burp interceptor


## Notes
- Only unary and server-streaming calls are supported in gRPC-Web.
- Recovered schema does NOT establish that any field/method is authorized — it only gives you the inputs to test.
- For metadata-identity and route-policy cases, require an actual cross-identity response/action or confirmed route+policy difference, not mere header acceptance or format difference.
- Exported schema integer types may be inferred and unresolved fields are comments, not usable declarations — verify against traffic.


## Related
- mass-assignment-cwe-915
- idor.md
- web-api-pentesting (method-authorization, identity-context)
- cors-bypass.md

---

