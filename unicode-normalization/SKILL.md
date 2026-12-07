---
name: unicode-normalization
description: Unicode normalization and best-fit mapping attacks. NFKC/NFKD/casefold and best-fit transforms applied after validation collapse benign characters into ASCII metacharacters or collide distinct inputs, bypassing filters (feeding XSS/SQLi) and enabling account-collision ATO (homoglyph, dotless-i, fullwidth). Triggers: input validated then normalized or lowercased, overlong UTF-8, fullwidth/homoglyph characters. Use when a transform happens between the security check and the sink.
---

# unicode-normalization — consolidated hunting skill

> **Consolidated skill (card-built).** Folded from the methodology/cards/vuln library; card sources are cited inline. The cards directory under the engagement tree is left intact.

# ═══ Technique cards (folded from methodology/cards/vuln) ═══

_2 technique cards folded into this skill:_

- `unicode-injection.md`
- `unicode-normalization.md`

## Cards

<!-- card:unicode-injection.md -->
### ▸ Unicode Injection - post-validation normalization/Best-Fit to ASCII metachars
*source: `methodology/cards/vuln/unicode-injection.md`*

# Unicode Injection - post-validation normalization/Best-Fit to ASCII metachars

`pentesting-web/unicode-injection/README.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/unicode-injection/README.md)

> When an app validates input in one Unicode representation but then implicitly normalizes/re-encodes/Best-Fit-converts it, benign-looking Unicode lookalikes mutate into ASCII metacharacters AFTER validation - yielding XSS, SQLi, path traversal/LFI, command injection or logic bugs.

## Fire when you see (fingerprints)
- Input validated then uppercased/lowercased/normalized before use (Unicode->ASCII transform after check)
- Microsoft SQL Server with varchar/char/text columns and non-UTF collations / code pages (CP1252 shown as iso_1)
- Implicit conversion nvarchar->varchar; dynamic SQL using non-Unicode literals 'payload' instead of N'payload'
- Case-insensitive collations (*_CI_* e.g. French_CI_AS) on security-sensitive comparisons
- Backend transforms \u prefix into % (㱋 -> %3c4b -> <4b)
- Backend mishandles emojis / converts between Windows-1252 and UTF-8 then to ASCII


## Detection
- Recon MSSQL collation/code page: SELECT SERVERPROPERTY('Collation'); SELECT DATABASEPROPERTYEX(DB_NAME(),'Collation'); query INFORMATION_SCHEMA.COLUMNS for DATA_TYPE/CHARACTER_SET_NAME/COLLATION_NAME
- Compare PRE-insert vs POST-read values (not just the reflected request) to catch DB-side mutation
- Check whether the app uses VARCHAR metadata + Unicode client input; probe both 'payload' and N'payload'
- Test case collisions: SELECT IIF('abc'='ABC',1,0) and LIKE under CI collation
- Try \u-prefixed chars to see if backend rewrites \u to %


## Exploitation
- SQL Server Windows Best Fit: fullwidth/compatibility Unicode lookalikes silently map to ASCII metachars on nvarchar->varchar conversion (not standard normalization)
- Stored XSS after DB storage: insert N'<script>alert(x)</script>' lookalikes that filter misses but MSSQL converts to real <script> when later rendered
- Path traversal/LFI after storage: Unicode dot/slash/backslash lookalikes stored in narrow column become ..\..\..\Windows\win.ini when reused to build paths
- ? fallback reconstruction: when no Best Fit mapping exists, Windows code pages fall back to ? - rebuilds blocked syntax like <?php
- Unicode normalization (uppercase/lowercase) transforms Unicode to new ASCII chars post-check
- \u -> % transform injects arbitrary chars (< -> %3c -> <)
- Emoji / encoding-mismatch chain: Windows-1252->UTF-8 then UTF-8->ASCII//TRANSLIT normalizes a quote-like char into < making img onerror payload execute


## Escalation
- Stored XSS in victim/rendered context
- SQLi via injected quote/metachars
- Path traversal/LFI to read sensitive files
- Command injection; logic bypass (CI-collation collisions on usernames/API keys/role names/object IDs/allow-deny lists)


## Bypasses
- Defeats ASCII-only input filters because the dangerous char only exists AFTER post-validation conversion/normalization
- CI collations defeat case-sensitive allow/deny-list and equality assumptions


## Payloads
```
FULLWIDTH LESS-THAN U+FF1C '＜' -> '<' in narrow varchar column
N'〈script〉alert(ʹxʹ)〈/script〉' -> <script>alert('x')</script>
N'．．∖．．∖．．∖Windows∖win.ini' -> ..\..\..\Windows\win.ini
N'<˭php' -> <?php (? fallback)
< (char 㱋 '㱋' => %3c4b => <4b when \u->% )
mb_convert_encoding($a,'UTF-8','Windows-1252') then iconv('UTF-8','ASCII//TRANSLIT',...) on '＜img src=x onerror=alert(document.domain)//' -> <img src=x onerror=alert(document.domain)//
```


## Tools
- unicode-explorer.com (find needed lookalike chars / codepoints)


## Notes
- Core pattern: (1) validate in one representation, (2) implicit convert/normalize/re-encode, (3) converted value becomes dangerous after validation
- MSSQL 'text' literals are non-Unicode by default even into NVARCHAR columns - use N prefix for wide strings
- Try fullwidth, modifier and other compatibility chars for < > ' " / \ . - ?


## Related
- pentesting-web/unicode-injection/unicode-normalization.md
- SQLi
- XSS
- path-traversal / LFI
- WorstFit (Orange Tsai/DEVCORE), Synacktiv SQL Server Unicode

---

<!-- card:unicode-normalization.md -->
### ▸ Unicode Normalization
*source: `methodology/cards/vuln/unicode-normalization.md`*

# Unicode Normalization

`pentesting-web/unicode-injection/unicode-normalization.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/unicode-injection/unicode-normalization.md)

> Normalization/transliteration discrepancies (NFKC/NFKD folding, casefold, best-fit, overflow) let a 'safe' Unicode input become dangerous ASCII after a security control runs, enabling filter bypass, account collisions, cookie-prefix bypass, and argument injection.

## Fire when you see (fingerprints)
- A value echoed back changes after submission (sent KELVIN SIGN U+212A %e2%84%aa, 'K' comes back) -> normalization in use
- Signup/invite accepts raw Unicode; login/reset/admin-search/SSO callback canonicalizes (NFC/NFKC/casefold/IDNA)
- Regex-validated URL/input in open-redirect or SSRF flows
- Security-critical cookies with __Host-/__Secure- prefixes
- Windows-backed sinks reaching ANSI APIs / CLI wrappers (code pages 932/936/950)
- ASCII character blocklists with brittle validation


## Detection
- Echo probe: send U+212A (%e2%84%aa) and watch for 'K' in response; or multi-char canary normalizing to 'Leonishan'
- Local triage: unicodedata.normalize('NFKC', c) + urllib.parse.quote over candidate chars (U+212A, fullwidth U+FF07/FF02/FF0F, U+FE64/FE65, soft hyphen U+00AD)
- Account flows: replay same logical identifier as raw, lowercase, casefold(), NFC, NFKC, punycode, compatibility chars across every flow
- Cookie test: inject leading Unicode whitespace before __Host-/__Secure- and check if backend trims before validation while browser does not
- Windows argument-injection probe: prefix option-like inputs with %AD (soft hyphen) and look for '-' in logs/downstream process args


## Exploitation
- SQLi filter bypass: app strips ' then normalizes -> send %ef%bc%87 (fullwidth apostrophe) which folds to ' AFTER stripping, resurrecting injection
- XSS: compatibility characters normalize into HTML-significant chars (sent as %e2%89%ae or %u226e form) to smuggle past filters
- Account/identifier collisions: raw stored on one endpoint but canonicalized match on another -> duplicate-account creation, password-reset confusion, zero-interaction ATO
- Regex/SSRF/open-redirect: input normalized for the regex check but used as-is when fetched -> allowlist bypass
- Best-Fit/WorstFit (Windows): U+00AD soft hyphen -> '-' on CP 932/936/950 at ANSI conversion -> argument injection, path traversal, arg splitting, env-var confusion
- Unicode overflow: byte max 255 overflows (0x4e41,0x4f41,0x5041,0x5141 -> 'A') when sink truncates code point to single byte before validation/exec


## Escalation
- Full WAF-bypassing SQLi payload built entirely from compatibility chars (e.g. ' or 1=1-- -)
- Zero-interaction ATO via cross-endpoint normalization mismatch
- Cookie prefix bypass -> session fixation (__Host-/__Secure- confusion)
- Client-side overflow variant: String.fromCharCode(0x10000+0x31,...) -> '1337' to beat JS blocklists


## Bypasses
- NFKC/NFKD fold fullwidth symbols, superscripts, modifier letters, ligatures into ASCII
- Do NOT conflate with homoglyph/confusables: look-alike strings may not normalize to same bytes
- Soft hyphen U+00AD and fullwidth slash %EF%BC%8F combined for path sinks
- Unicode whitespace trimmed server-side but preserved by browser (parser discrepancy)


## Payloads
```
' or 1=1-- -  ==  %ef%bc%87+%e1%b4%bc%e1%b4%bf+%c2%b9%e2%81%bc%c2%b9%ef%b9%a3%ef%b9%a3+%ef%b9%a3
" or 1=1-- -  ==  %ef%bc%82+%e1%b4%bc%e1%b4%bf+%c2%b9%e2%81%bc%c2%b9%ef%b9%a3%ef%b9%a3+%ef%b9%a3
Fullwidth char map: ' %ef%bc%87, " %ef%bc%82, / %ef%bc%8f, = %e2%81%bc, o %e1%b4%bc, r %e1%b4%bf, 1 %c2%b9
document.cookie = `${String.fromCodePoint(0x2000)}__Host-session=fixated; Domain=.example.com; Path=/; Secure`
String.fromCharCode(0x10000 + 0x31, 0x10000 + 0x33, 0x10000 + 0x33, 0x10000 + 0x37) // 1337
recollapse -m 3,6,7 -e 1 'https://legit.example.com'
```


## Tools
- recollapse (regex/normalization fuzzing modes 3=normalization,6=casefold,7=byte-truncation)
- sqlmap_to_unicode_template
- ffuf (pipe recollapse output)
- ActiveScan++, Hackvertor, Shazzer Unicode table (PortSwigger overflow helpers)
- Python unicodedata


## Notes
- Four algorithms NFC/NFD/NFKC/NFKD; NFKC/NFKD most offensive (compatibility folding)
- Equivalence tables: appcheck-ng unicode_normalization.html and 0xacb.com/normalization_table
- Overflow research added to ActiveScan++/Hackvertor/Shazzer


## Diagrams to review (not in text)
- `../../images/image (312) (2).png` — Table of Unicode characters usable for XSS (which compatibility chars fold into HTML-significant characters). The specific char list is NOT fully restated in prose - open to read the exact code points.
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (312) (2).png


## Related
- ../../generic-methodologies-and-resources/phishing-methodology/homograph-attacks.md
- SQL injection
- XSS
- Open Redirect / SSRF url-format-bypass
- Cookie security / __Host- __Secure- prefixes

---

