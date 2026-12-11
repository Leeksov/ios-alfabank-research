# ios-alfabank-research

Static reverse engineering of **Arena 1.2.0** (`com.aarena.app`): the Alfa-Bank iOS banking app, shipped on the App Store disguised as a "spy mystery" game.

The focus is on the client-side security controls: what exists, how it is implemented, and what it actually enforces.

> Private research notes. The repository contains no application binaries, only findings, derived data and tooling.

## Findings

| Area | Result | Details |
|---|---|---|
| Disguise | Banking app under game branding; Swift modules/types renamed into a detective vocabulary | [01](docs/01-app-overview.md) |
| String protection | Every literal stored as `[UInt16]`, `byte = elem >> 3`. Fully reversed, ~82k strings recovered | [02](docs/02-string-obfuscation.md) |
| Jailbreak detection | Custom, broad (paths, loaded images, `fork`, URL schemes, sandbox write). **Advisory only**: one-time alert | [03](docs/03-jailbreak-detection.md) |
| TLS pinning | Remote SPKI pin set, RSA-signed, custom trust anchors for bootstrap | [04](docs/04-tls-pinning.md) |
| Proxy / MITM | System proxy settings check, switches the app into a separate mode | [05](docs/05-proxy.md) |
| Anti-fraud | Server-driven: IMSI (SIM swap) confirmation, untrusted-device limits | [06](docs/06-antifraud.md) |
| Attack surface | 738 API endpoints, hosts, URL schemes, embedded tokens | [07](docs/07-attack-surface.md) |
| Not present | Commercial RASP, anti-debug, code-signature / re-sign checks, App Attest (bank code) | [08](docs/08-assessment.md) |

## Binary layout

```mermaid
flowchart LR
    subgraph IPA["Arena.app (com.aarena.app)"]
        A["Arena<br/>launch flow, JB alert decision"]
        subgraph FW["Frameworks"]
            CK["ArenaCoreKit<br/>NetCore, pinning, proxy,<br/>jailbreak detector"]
            EK["ArenaEventKit<br/>features, IMSI anti-fraud"]
            AK["ArenaAnalyticsKit<br/>UI kit, Firebase, Crashlytics"]
            QK["ArenaQuestKit<br/>Yandex MapKit, OpenSSL"]
            SK["ArenaSharedKit<br/>Sentry"]
            PS["ArenaProvidersKit<br/>ArenaServicesKit"]
        end
        X["Extensions<br/>NotificationContent / Service, Widget"]
    end
    A --> CK & EK & AK & QK & SK & PS
    EK --> CK
    CK --> AK
    A -. HTTPS .-> API[("avantura.quest/api/v1")]
    QK -. App Attest .-> YM[("Yandex / Yango map proxy")]
```

## Repository layout

```
docs/                 write-up, one topic per file
data/strings/*.tsv    decrypted strings per binary: file_offset<TAB>'string'
data/api_endpoints.tsv  binary<TAB>relative endpoint
tools/                static analysis scripts (Python 3, macOS: objdump, otool, xcrun)
```

## Reproducing

Requirements: macOS with Xcode command-line tools (`objdump`, `otool`, `xcrun dyld_info`, `swift-demangle`), Python 3, and optionally [`ipsw`](https://github.com/blacktop/ipsw) for Swift and ObjC metadata.

```sh
# 1. recover strings from any binary of the app
python3 tools/scanstr.py Arena.app/Frameworks/ArenaCoreKit.framework/ArenaCoreKit > core.tsv

# 2. annotated disassembly (imports, decrypted strings, C strings)
python3 tools/adis.py .../ArenaCoreKit 11e088 11e6f0 --calls

# 3. who references a string / who calls a function
python3 tools/xref.py .../ArenaCoreKit 2f42828
python3 tools/callers.py .../ArenaCoreKit 11e088 11e08c
```

See [docs/09-methodology.md](docs/09-methodology.md) for the full workflow and tool reference.

## Conventions

- Addresses are VM addresses. Frameworks map VM == file offset. The main executable is based at `0x100000000`.
- **Confirmed** = read in disassembly. **Inferred** = derived from names, strings or structure, not traced end-to-end.
