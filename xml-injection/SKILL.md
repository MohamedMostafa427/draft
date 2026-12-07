---
name: xml-injection
description: XML injection — injecting tags, elements, or attributes into server-built XML documents to alter structure, forge fields, or bypass logic, explicitly distinct from external-entity (XXE) attacks. Triggers: user input concatenated into XML the server constructs (SOAP bodies, config, feeds, exports) without proper encoding. Use when you can reshape an XML document's structure rather than load external entities.
---

# xml-injection — consolidated hunting skill

> **Consolidated skill (card-built).** Folded from the methodology/cards/vuln library; card sources are cited inline. The cards directory under the engagement tree is left intact.

# ═══ Technique cards (folded from methodology/cards/vuln) ═══

_1 technique card folded into this skill:_

- `xml-injection.md`

## Cards

<!-- card:xml-injection.md -->
### ▸ XML Injection (Tag Injection)
*source: `methodology/cards/vuln/xml-injection.md`*

# XML Injection (Tag Injection)

`pentesting-web/xml-injection.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xml-injection.md)

> Unencoded XML metacharacters in user input let an attacker inject elements/comments/CDATA into a server-built XML document, overriding trusted fields (e.g. privilege IDs) or smuggling markup past filters — distinct from XXE and works with entities/DTDs disabled.

## Fire when you see (fingerprints)
- User input embedded into a server-constructed XML document (XML store record, SOAP/XML-RPC request to a backend)
- Injected XML metacharacters cause parser errors / 500 / changed behavior
- Input reflected into XML without encoding (raw < & " vs <)
- Registration/profile forms where a field like userid sets privileges in XML
- Frontend builds SOAP/XML-RPC from form or JSON fields


## Detection
- Send each metacharacter alone in every value and watch for parser errors/500/behavior change: ' and " (break attribute values), foo< (malformed element), <!-- (unclosed comment), &foo (undefined entity), ]]> (closes a CDATA wrapper)
- Compare against the encoded form < to confirm the server does not escape input


## Exploitation
- Add an element: close the current element, inject your element, reopen the closed one so server markup stays valid — e.g. inject a second <userid>0</userid> that the consumer trusts as last-wins
- Hide the original element with a comment: open <!-- in one controlled field and close --> in a later field so the server's real element (e.g. the legitimate userid) is commented out, leaving only the injected one, still DTD-valid
- CDATA output-filter bypass: wrap markup chars in CDATA sections that get stripped when XML is rendered to HTML, reconstructing <script>alert('xss')</script>


## Escalation
- Override privilege-setting fields (inject userid=0/admin) during registration -> privilege escalation
- Inject sibling parameters into a frontend-built SOAP/XML-RPC request to set backend parameters never exposed in the UI
- XInclude to read local files when you control a value but not document structure


## Bypasses
- Comment-based hiding keeps the document DTD/schema-valid while removing the server's original element (defeats single-occurrence schema constraints)
- CDATA sections hide markup from input filters when delimiters are merely stripped on HTML output


## Payloads
```
E-mail: tony@evil.net</mail><userid>0</userid><mail>tony@evil.net
Password: Un6R34kb!e</password><!--   (and later field) --><userid>0</userid><mail>tony@evil.net
<![CDATA[<]]>script<![CDATA[>]]>alert('xss')<![CDATA[<]]>/script<![CDATA[>]]>
```


## Notes
- Not XXE: uses ordinary elements/comments/CDATA, so it works even when entities and DTDs are disabled
- A DTD/schema allowing only one of a field rejects the duplicate-element technique; use the comment-hiding variant instead


## Related
- xxe-xee-xml-external-entity.md
- xxe-xee-xml-external-entity.md#xinclude
- xpath-injection.md
- XSS

---

