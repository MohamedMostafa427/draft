# iOS Application Security Testing Reference

Operator reference for assessing native iOS apps: platform protections, lab setup (signing, simulator, jailbreak), pulling/installing IPAs, device access over SSH/libimobiledevice, intercepting TLS with Burp (device + simulator), SSL-pinning and jailbreak-detection bypass with Frida/Objection, automated static analysis with MobSF, and full reverse engineering (class/swift dumps, hooking, string-deobfuscation, binary patching). Read this when you have an iOS target — a jailbroken or non-jailbroken device, a macOS+simulator setup, or just an IPA — and need to set up tooling, defeat client-side protections, or analyze the binary.

## Contents

- iOS Security Basics (sandbox, Data Protection, Keychain, entitlements)
- Pentesting Environment Setup (signing, simulator, emulator, jailbreaking, JB detection/bypass)
- Getting / Pulling / Installing the IPA (ipatool, device pull, install)
- SSH & libimobiledevice Commands
- Intercepting Traffic with Burp (physical device + simulator)
- SSL Pinning & Jailbreak-Detection Bypass (Frida, Objection)
- Automated Static Analysis (MobSF)
- iOS Reverse Engineering (class-dump, swift-dump, Frida hooks, Ghidra patching)

---

## iOS Security Basics

Layered platform protections the tester must understand and often defeat.

- **Privilege separation & sandbox** — apps run as regular user; each app isolated in its own sandbox, cannot reach other apps' data or system resources.
- **Data Protection** — Secure Enclave (SEP) encrypts data with device-specific 256-bit AES keys. Four file protection levels:
  - `Complete Protection` — locked until device unlock.
  - `Protected Unless Open` — accessible if file was open before lock.
  - `Protected Until First Unlock` — available after first unlock post-restart (common for background apps; data extractable after one unlock).
  - `No Protection` — device-ID-only key; allows remote wipe.
- **Keychain** — secure credential store (passwords/tokens), encrypted with device + passcode keys. **Persists after app deletion** → dev must clear on install/logout; stale keychain items are a finding. Dump with `ios keychain dump` (objection).
- **App capabilities** — sandbox apps request resource permissions (camera/location/photos) via Info.plist + user prompt.
- **Entitlements** — special permissions exceeding sandbox (Data Protection, shared keychain). Configured in Xcode / embedded in IPA provisioning profile. Apps signed with the same cert can share keychain/resources — review for over-broad sharing.

---

## Pentesting Environment Setup

### Provisioning / signing
- Running app from source on real device needs a provisioning identity: Apple Developer Program **$99/yr**, or free profile (Xcode 7.2+).
- Free profile: Xcode → Preferences → Accounts → Add Apple ID → Manage Certificates → add Apple Development cert. On device trust the computer, then Settings → General → Profiles & Device Management → trust the profile. Lets you test on a real iPhone without jailbreak.
- Provisioning profiles on device: `/Library/MobileDevice/ProvisioningProfiles`.

### Simulator (macOS only, ships with Xcode)
- Simulator ≠ emulator — mimics behavior, not exact hardware; limited vs jailbroken device. Install Xcode only from App Store.
- Simulator devices: `/Users/<username>/Library/Developer/CoreSimulator/Devices`.
- Open: Xcode → Open Developer Tools → Simulator.
- Find booted sim UID:
```bash
xcrun simctl list | grep Booted
# e.g. iPhone 8 (BF5DA4F8-6BBE-4EA0-BA16-7E3AFD16C06C) (Booted)
```
- App **data** container: `/Users/<username>/Library/Developer/CoreSimulator/Devices/{UID}/data/Containers/Data/Application`
- App **package**: `/Users/<username>/Library/Developer/Xcode/DerivedData/{Application}/Build/Products/Debug-iphonesimulator/`

### Emulator
- **Corellium** — only public iOS emulator; enterprise SaaS, per-user license, no trial.

### Jailbreaking
- Bypasses code-signing to run unsigned code; disables integrity checks. Unlike Android, iOS *requires exploits* (no custom ROM / bootloader unlock). Downgrades limited by SHSH signing windows — check signing status at ipsw.me; **don't update test devices** unless re-jailbreak guaranteed.
- Types: **Tethered** (computer each reboot), **Semi-tethered** (boots non-JB without computer), **Semi-untethered** (manual re-JB on device), **Untethered** (permanent).
- Tools: **Checkra1n** (A7–A11), **Palera1n** (A8–A11, iOS 15.0–16.5), **Unc0ver** (≤ iOS 14.8). Resources: canijailbreak.com, theiphonewiki.com, r/jailbreak.
- Benefit: full filesystem access, unapproved apps, extra APIs.

### Jailbreak detection & bypass
- Detection indicators: presence of JB files/folders; read/write outside sandbox; altered API behavior; OpenSSH service present; `/bin/sh` returns 1 instead of 0.
- Bypass: objection `ios jailbreak disable`; or install **Liberty Lite** (ryleyangus.com/repo). Frida codeshare (see Frida section). Reference: OWASP MASTG.

---

## Getting / Pulling / Installing the IPA

### ipatool (App Store download, macOS)
```bash
brew install ipatool
ipatool auth login -e you@example.com      # interactive; prompts pw + 2FA code
ipatool auth info                          # show logged-in account
ipatool list-versions -i 1624045881 --format json        # list versions + external-version-ids + bundle id
ipatool list-versions -i 1624045881 --format json | jq '.'
ipatool download -i 1624045881 -o ./App.ipa              # latest
ipatool download -i 1624045881 -o ./App.ipa --purchase   # acquire license if not owned
ipatool download -i 1624045881 --external-version-id <EXTERNAL_ID> -o ./App.ipa  # specific version
```
- App id `1624045881` = Flink Workforce (`com.goflink.workforce`). Avoid `-p`/`--auth-code` on shared machines (shell history leak).

### Installing
- **Xcode** (compile & run), **ideviceinstaller** (libimobiledevice), Cydia Impactor, or App Store (limited debug). **Apple Configurator** also installs IPAs.

### Pull IPA from jailbroken device (re-package app bundle)
```bash
ssh root@10.11.1.1
find /var/containers/Bundle/Application/ -name "*.app"
cd /tmp/ && mkdir Payload
cp -r /var/containers/Bundle/Application/<UID>/DVIA-v2.app /tmp/Payload/
cd /tmp/ && zip -r DVIA-v2.ipa Payload      # then scp the .ipa off-device
```

---

## SSH & libimobiledevice Commands

### SSH (virtual / physical via USB)
```bash
ssh root@10.11.1.1                                   # virtual device
iproxy 2222 22 && ssh root@localhost -p 2222         # physical over USB
find /private/var/containers/Bundle/Application/ -name "*.app"   # locate installed app bundles
scp root@10.11.1.1:/etc/master.passwd ~/Downloads/   # pull file from device
scp ./payload.txt root@10.11.1.1:/var/mobile/Documents/         # push file to device
```
App data containers live under `/var/mobile/Containers/Data/Application/<UID>/`.

### libimobiledevice
```bash
ideviceinfo                                          # device info
ideviceinstaller --list-apps
ideviceinstaller --install ./DVIA-v2.ipa
ideviceinstaller --uninstall com.highaltitudehacks.DVIAswiftv2
idevicebackup2 encryption on "[PASSWORD]"
idevicebackup2 backup --full ~/Backups/
idevicebackup2 restore --system --settings --password "[PASSWORD]" ~/Backups/
idevicebackup2 info ~/Backups/
idevicesyslog                                        # live system logs
idevicecrashreport --keep ~/Reports/                 # pull crash reports
```
- **Backups are a data-extraction vector** — an encrypted backup + known password yields app data without device root.

---

## Intercepting Traffic with Burp Suite

### Physical device — proxy + cert setup
1. Burp → Proxy → Options: listener on `8080`, bind to **All interfaces**.
2. iOS: Settings → Wi-Fi → (i) → HTTP Proxy → Manual → Server = your computer IP (`ifconfig`/`ipconfig`), Port = `8080`.
3. Install CA: Safari → `http://burp` → downloads `cacert.der`.
4. Settings → General → VPN & Device Management → install **Burp Suite Professional CA** profile.
5. Settings → General → About → Certificate Trust Settings → enable **full trust** for the Burp CA. (Trust toggle is required separately from install, or HTTPS fails.)

### iOS Simulator + Burp (macOS, no device)
- Simulator inherits **macOS system network settings** → proxy macOS, not the sim.
1. Local IP: System Preferences → Network → Wi-Fi → Details (e.g. 192.168.1.100).
2. Burp Proxy listener on `8080`, bind specific IP or All interfaces; confirm Running.
3. System Preferences → Network → Wi-Fi → Advanced → Proxies: enable **Web Proxy (HTTP)** and **Secure Web Proxy (HTTPS)**, both `127.0.0.1:8080`. **Launch the simulator AFTER setting proxy** — it reads settings at launch; restart sim if changed.
4. Install CA: Simulator Safari → `http://burp` (or `http://<local-ip>:<port>`) → download PortSwigger CA → Settings → General → VPN & Device Management → install → About → Certificate Trust Settings → enable trust.
5. Burp Proxy → Intercept on; test with a site, confirm in HTTP History.
- Troubleshoot: no traffic → listener running? correct IP/port? sim launched after proxy set? Intercept off unless inspecting. Cert errors → re-download/re-trust CA.

---

## SSL Pinning & Jailbreak-Detection Bypass

### SSL pinning bypass options
- **Non-jailbroken**: Frida + Objection, or patch & re-sign the app.
- **Jailbroken**: Frida, Objection, or **SSL Kill Switch 2** (github.com/nabla-c0d3/ssl-kill-switch2).

### Frida server on jailbroken device
```bash
pip install frida-tools
ssh root@10.11.1.1
echo "deb https://build.frida.re/ ./" >> /etc/apt/sources.list.d/cydia.list
apt update && apt install re.frida.server
nohup frida-server &
```
```bash
frida-ls-devices
frida-ps -U                       # running processes
frida-ps -Uai                     # installed apps
frida -U -n DVIA-v2               # attach
frida-trace -U -n DVIA-v2 -l test.js
frida-discover -U -n DVIA-v2      # discover called classes/methods
frida-trace -U -n DVIA-v2 -i "*jailbreak*/i"     # trace by function name
frida-trace -U DVIA-v2 -m "*[Jailbreak* *]"      # trace ObjC methods
# Codeshare jailbreak bypass:
frida --codeshare incogbyte/ios-jailbreak-bypass -f YOUR_BINARY
frida --codeshare incogbyte/ios-jailbreak-bypass -U -p 2516
```

### Hooking Swift — find mangled symbol
```javascript
const className = "JailbreakDetection".toLowerCase();
const methodName = "isJailbroken".toLowerCase();
function searchSwiftExports(className, methodName) {
    var modules = Process.enumerateModulesSync();
    var found = false;
    modules.forEach(function(module) {
        Module.enumerateExportsSync(module.name).forEach(moduleExport => {
            if (-1 < moduleExport.name.toLowerCase().indexOf(className) < moduleExport.name.toLowerCase().indexOf(methodName)) {
                console.log("Found matching", moduleExport.type, "in module", module.name, ":"+ moduleExport.name, "at", moduleExport.address);
                found = true;
            }
        });
    });
    if (!found) console.log("No matching export found!");
}
searchSwiftExports(className, methodName);
```

### Force Swift return value (defeat jailbreak check)
```javascript
var myMethod = Module.findExportByName(null, "$s7DVIA_v232JailbreakDetectionViewControllerC12isJailbrokenSbyF");
if (myMethod) {
    Interceptor.attach(myMethod, {
        onLeave: function (retval) {
            console.log("Original:", retval.toInt32());
            retval.replace(0);   // false
        }
    });
} else { console.log("Hooking Swift method failed!"); }
```

### Objection
```bash
pip install objection
ssh root@10.11.1.1 && nohup frida-server &
objection -g DVIA-v2 explore
env                              # environment / paths
ios bundles list_bundles
ios bundles list_frameworks
ios sslpinning disable           # bypass SSL pinning
ios jailbreak disable            # bypass jailbreak detection
ios ui biometric_bypass          # bypass TouchID/FaceID
ios hooking list classes
ios hooking list class_methods JailbreakDetection
ios hooking watch method "+[JailbreakDetection isJailbroken]" --dump-args --dump-return
ios keychain dump                # dump keychain secrets
ios hooking set return_value "+[JailbreakDetection isJailbroken]" false
objection -g DVIA-v2 explore --script disable_security.objection
```
`disable_security.objection`:
```
ios jailbreak disable
ios sslpinning disable
ios ui biometric_bypass
```

---

## Automated Static Analysis

### MobSF
```bash
docker pull opensecurity/mobile-security-framework-mobsf:latest
docker run -it --rm -p 8000:8000 opensecurity/mobile-security-framework-mobsf:latest
# default creds: mobsf / mobsf  (http://localhost:8000)
```
- **Ostorlab** (ostorlab.co) — additional SaaS static analysis option.

---

## iOS Reverse Engineering

Prereqs: DVIA-v2 IPA (target practice), **Ghidra** (decompiler), arm64/AARCH64 assembly basics.

### Decompile / dump classes (ipsw)
```bash
brew install blacktop/tap/ipsw
unzip ./DVIA-v2.ipa                          # extract IPA (it's a zip)
./Payload/DVIA-v2.app/DVIA-v2                 # the Mach-O binary (no extension inside .app)
ipsw class-dump ./Payload/DVIA-v2.app/DVIA-v2 --headers -o ./class_dump          # ObjC classes/headers
ipsw swift-dump ./Payload/DVIA-v2.app/DVIA-v2 > ./swift_dump_mangled.txt
ipsw swift-dump ./Payload/DVIA-v2.app/DVIA-v2 --demangle > ./swift_dump_demangled.txt
```
Automation script: unzip IPA → `find -name "*.app"` → binary = `<app>/<basename>` → run `ipsw class-dump --headers` + `ipsw swift-dump` (mangled + `--demangle`) into per-app output dirs.

### Reading decompiled output — what to prioritize
- **ObjC headers (class-dump):** classes named `*Manager`/`*Client`/`*Controller`/`*Handler` centralize logic; protocols/delegates reveal callback flows; ivars typed `NSString`/`NSData`/`NSDictionary`/`NSUserDefaults`/Keychain wrappers = secret storage; methods named `login`/`authenticate`/`fetch`/`send`/`encrypt`/`decrypt`/`verify`/`jailbreak`/`root`/`entitlement` = high priority; `NSURLSession`/`CFNetwork` wrappers = network surface.
- **Swift symbols (swift-dump):** names like `UserStore`/`NetworkClient`/`CryptoService`; demangled methods (`loginButtonTapped`, `fetchData`, `encryptData`); platform-check hints (`isJailbroken`, `hasRootedFilesystem`) and obfuscation helpers (`reveal`, `obfuscate`).
- Tag classes Informational / Sensitive / High-priority; build flow map `UI → Controller → Manager → Network/Storage`.

### Hypotheses → confirm (Where → What → How)
- "Reads credentials from text field then calls `NetworkClient.sendAuth` → check plaintext transmission."
- "Calls `KeychainWrapper.save(token:)` → check protection attributes."
- "`JailbreakChecker`/`Obfuscator` referenced → check runtime return value and consumer."

### Deeper static (Ghidra/IDA/Hopper)
- Inspect: control flow gating privileged paths/feature flags; constants/embedded data (strings, URLs, magic numbers, salts); opaque/indirect calls (vtables, callbacks, obfuscation); crypto (CommonCrypto/CryptoKit/custom). Rename locals for clarity.

### Risk patterns (grep targets)
- Hardcoded secrets (API keys/tokens/salts); plain HTTP or custom unauthenticated protocols; secrets in files / `NSUserDefaults` / unprotected SQLite; weak/custom crypto reimplementing known algos; explicit jailbreak/root/emulation/integrity checks.

### Decompiled-output checklist
- [ ] Map classes → responsibilities
- [ ] Flag methods dealing with network, auth, crypto, file I/O, or system checks
- [ ] Inspect disassembly for constants and opaque call sites
- [ ] Form hypotheses: inputs → processing → outputs
- [ ] Use dynamic observation to confirm/refute
- [ ] Document exact symbol names, file/line, and observed runtime values

### Frida hook — read Swift string return (defeat string obfuscation)
Hooks DVIA `Obfuscator.reveal`; handles Swift's inline (small string, in x0/x1 registers) vs heap (x1+32 offset) storage:
```javascript
function messageFromArray(arr){var r=arr.reverse(),m='';for(var i=0;i<r.length;i++){if(r[i]==0)break;m+=String.fromCharCode(r[i]);}return m;}
function getMessage(x0,x1){
  var firstByte=x0.toString().slice(0,4),message='';
  if(firstByte==0xf0){var loc=x1.add(32);message=Memory.readUtf8String(loc);}  // heap, +32 header
  else{
    var firstArg=x0.toString().slice(2),firstChars=[];
    for(var i=0;i<firstArg.length;i+=2)firstChars.push(parseInt(firstArg.slice(i,i+2),16));
    var firstMessage=messageFromArray(firstChars);
    var secondArg=x1.toString().slice(4),secondChars=[];
    for(var i=0;i<secondArg.length;i+=2)secondChars.push(parseInt(secondArg.slice(i,i+2),16));
    message=firstMessage+messageFromArray(secondChars);
  }
  return message;
}
var myMethod = Module.findExportByName(null, "$s7DVIA_v210ObfuscatorC6reveal3keySSSays5UInt8VG_tF");
if (myMethod) {
  Interceptor.attach(myMethod, {
    onEnter: function(){ console.log("Hooked Obfuscator +reveal"); },
    onLeave: function(retval){ console.log("Returned:", getMessage(this.context.x0, this.context.x1), "(", retval, ")"); }
  });
} else { console.log("Hooking Swift method failed!"); }
```

### Patching the binary with Ghidra (static jailbreak-check defeat)
1. Extract binary: rename `.ipa`→`.zip`, unzip, `Payload/DVIA-v2.app/DVIA-v2`.
2. Ghidra: new project → File → Batch Import the binary → double-click → analyze (enable "Decompiler Parameter ID").
3. Symbol Tree → find `isJailbroken`. In return, locate `local_11` (sig `byte JailbreakDetection::isJailbroken(...)`).
4. On assembly line `and w0, w8, #01` → right-click → Patch Instruction → change to `mov w0, #0x0` (w0 = return register → always returns 0/false).
5. File → Export Program → "Original File"; replace original binary in Payload.
6. `zip -r DVIA-V2-patched.ipa Payload/` → re-sign & install.
