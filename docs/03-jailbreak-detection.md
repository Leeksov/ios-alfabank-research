# 03. Jailbreak detection

Status: **confirmed** (detector and launch-time handling read in disassembly), except where marked.

## Location

| Item | Binary | Address |
|---|---|---|
| Detector class `GameServices.CaseServiceResultHandler` | ArenaCoreKit | type accessor `0x120548` |
| Conformance to `GameServices.CaseServiceResultEnvelope` | ArenaCoreKit | descriptor `0x256cdd0`, witness table `0x2b6c450` |
| `isJailbroken` getter (only protocol requirement) | ArenaCoreKit | `0x11e8b0` → `0x11e088` |
| Launch-time decision | Arena | `0x100678d80` (called from `0x1006793e4`) |

Collaborators (file manager, URL opener) are injected and called through protocol witness tables. The string lists are lazy `[String]` statics built under `swift_once`.

## Check pipeline

```mermaid
flowchart TD
    S(["isJailbroken  0x11e088"]) --> P1
    P1{"1. ~150 paths exist?<br/>loop 0x11e150, list 0x3253bb8"} -- yes --> J
    P1 -- no --> P2
    P2{"2. closures via 0x11eea4<br/>loaded-image names / fork()"} -- yes --> J
    P2 -- no --> F{"feature flag<br/>0x3253da8"}
    F -- on --> P3{"3. canOpenURL<br/>jailbreak schemes"}
    F -- off --> P4
    P3 -- yes --> J
    P3 -- no --> P4
    P4{"4. system dir probe<br/>list 0x3253bc8"} -- yes --> J
    P4 -- no --> P5
    P5{"5. write /private/jailbreak.txt<br/>0x11e8b4"} -- yes --> J
    P5 -- no --> N(["false"])
    J(["true"])
```

### 1. Path existence

About 150 paths (decrypted strings `0x2f3e638`–`0x2f41cc0` in ArenaCoreKit), including:

- rootless / modern: `/var/jb`, `/var/binpack`, `/var/binpack/Applications/loader.app`
- installers and markers: `/.installed_unc0ver`, `/.bootstrapped_electra`, `/.cydia_no_stash`, `/jb/jailbreakd.plist`, `/jb/libjailbreak.dylib`, `/jb/amfid_payload.dylib`
- tooling: `/usr/sbin/frida-server`, `/usr/bin/cycript`, `/usr/lib/libhooker.dylib`, `/usr/lib/libsubstitute.dylib`, `/usr/lib/TweakInject`
- apps: `Cydia`, `Sileo`, `Filza`, `Flex3`, `FlyJB`, `NewTerm`, `Icy`, `SBSettings`, `WinterBoard`, `blackra1n`, `FakeCarrier`
- bypass tweak preferences: `ABypass`, `FlyJB`, `Liberty`, `Shadow` (`me.jjolano.shadow.plist`), `Cephei`, `Substitute`
- package managers and shells: apt and Cydia dirs, `/etc/ssh/sshd_config`, `/var/root/.bash_history`
- app containers and caches: Filza, Sileo, Zebra, NewTerm, `com.xina.jailbreak`

### 2. Loaded images and `fork`

`0x11eb64`:

```
for i in 0 ..< _dyld_image_count():
    name = String(validatingUTF8: _dyld_get_image_name(i)).lowercased()
    if name.contains(any of list)  -> jailbroken
```

The list (`0x2f3b3b8`–`0x2f3ba48`): `frida`, `FridaGadget`, `CydiaSubstrate`, `MobileSubstrate.dylib`, `SubstrateLoader.dylib`, `SubstrateInserter`, `SubstrateBootstrap`, `libhooker`, `Substitute`, `TweakInject.dylib`, `cynject`, `libcycript`, `SSLKillSwitch.dylib`, `SSLKillSwitch2.dylib`, `Shadow`, `ABypass`, `FlyJB`, `Electra`, `Cephei`, `RocketBootstrap`, `WeeLoader`, `PreferenceLoader`, `AppSyncUnified-FrontBoard.dylib`, `CustomWidgetIcons`.

`0x11ef24`: resolves `fork` through `dlsym(RTLD_DEFAULT, "fork")` and calls it. A successful fork means the sandbox is broken; the child is terminated with `kill`.

### 3. URL schemes (feature-flagged)

`URL(string:)` and then `canOpenURL` through the opener witness, for `cydia://`, `sileo://`, `zbra://`, `undecimus://`, `xina://`, `apt-repo://`, `ssh://`, `icleaner://`, `postbox://`, `santander://` and others (`…://package/com.example.package`).

### 4. System directory probe (inferred semantics)

A throwing file-manager call over `/Applications`, `/Library/Ringtones`, `/Library/Wallpaper`, `/usr/arm-apple-darwin9`, `/usr/include`, `/usr/libexec`, `/usr/share`, `/var/lib/undecimus/apt`. The pattern matches a symlink / attributes check; the call itself was not resolved.

### 5. Sandbox write

`0x11e8b4` writes five random characters to `/private/jailbreak.txt` via the file-manager witness (`+0x10`) and removes the file (`+0x50`). A successful write means jailbroken.

## What happens on detection

```mermaid
sequenceDiagram
    participant L as Launch flow<br/>Arena 0x100678d80
    participant LA as LegacyInvestigatorIdentityCheck<br/>(LAContext wrapper)
    participant D as CaseServiceResultHandler
    participant ST as Settings
    participant UI as Alert
    L->>LA: sharedInstance.canUse
    alt cannot use
        L-->>L: skip block
    else can use
        L->>D: isJailbroken
        alt false
            L-->>L: continue launch
        else true
            L->>ST: jailbroken alert already shown?
            alt shown
                L-->>L: continue launch
            else not shown and feature flag on
                L->>UI: log "showing jailbreak alert"<br/>Settings.Jailbreak.info / .message
                L-->>L: continue launch
            end
        end
    end
```

The response is a **one-time informational alert**. No blocking, logout or crash path was found client-side. Any server-side consequence (device trust scoring) is not visible in the binary.

## Secondary list

ArenaAnalyticsKit and all three extensions carry a short, separate list: Cydia, `MobileSubstrate.dylib`, `/bin/bash`, `/usr/sbin/sshd`, `/etc/apt`, `/private/var/lib/apt/`, a `/private/JailbreakTest.txt` write and `cydia://`. This matches the common open-source snippet bundled by SDKs and is used for device-info reporting (inferred).

## Not present

- `ptrace(PT_DENY_ATTACH)`, `sysctl` `P_TRACED`, `getppid` checks in app code
- `DYLD_INSERT_LIBRARIES` environment check
- inline syscalls (`svc #0x80`), function-prologue or trampoline integrity checks
- any integrity protection of the detector itself

`getppid`, `task_get_exception_ports` and `sysctl` in ArenaSharedKit belong to Sentry, and `FIRCLSProcessDebuggerAttached` to Crashlytics. Both only use them to stay inactive under a debugger.
