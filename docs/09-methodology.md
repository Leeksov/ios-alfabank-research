# 09. Methodology

All work is static. Nothing was executed on a device.

```mermaid
flowchart TD
    IPA["decrypted IPA"] --> UZ["unzip, Info.plist, otool -l<br/>(LC_ENCRYPTION_INFO cryptid 0)"]
    UZ --> STR["strings / imports survey<br/>(no RASP vendor signatures)"]
    STR --> SD["ipsw swift-dump -V --extra<br/>types, protocols, witness tables"]
    SD --> DIS["objdump + adis.py<br/>found string decoder 0x11140c"]
    DIS --> FMT["reverse [UInt16] >> 3 format"]
    FMT --> SCAN["scanstr.py over all binaries<br/>~82k strings"]
    SCAN --> HUNT["keyword hunt in decoded strings"]
    HUNT --> XR["xref.py: data -> code"]
    XR --> CL["callers.py: code -> callers<br/>LC_FUNCTION_STARTS bounds"]
    CL --> WT["wt.py: witness tables -> implementations"]
    WT --> RPT["docs/"]
```

## Tools

All scripts are self-contained Python 3. They rely on `objdump`, `otool` and `xcrun dyld_info` / `swift-demangle` from the Xcode command-line tools. Caches go to `.cache/` (override with `ARENA_CACHE`). `adis.py` reads decoded strings from `data/strings/` (override with `ARENA_STRINGS`).

| Script | Usage | Output |
|---|---|---|
| `scanstr.py` | `scanstr.py BIN` | `file_offset<TAB>'string'` for every obfuscated literal |
| `decstr.py` | `decstr.py BIN obj ADDR` | decode one static string object |
| `adis.py` | `adis.py BIN START END [--calls]` | disassembly annotated with imports (stubs → GOT binds, demangled), decoded strings, C strings |
| `xref.py` | `xref.py BIN TARGET[-END] …` | ADRP+ADD / ADRP+LDR references into a data range |
| `callers.py` | `callers.py BIN LO HI` / `--fn ADDR` | BL/B call sites into a range; function bounds |
| `wt.py` | `wt.py BIN table ADDR [N]` | decoded chained-fixup pointers (witness tables, vtables) |

## Address model

| Image | VM ↔ file |
|---|---|
| frameworks, extensions | VM == file offset |
| `Arena` | VM == `0x100000000` + file offset |

Pointers in `__DATA` use chained fixups (`DYLD_CHAINED_PTR_64_OFFSET`). In a rebase, the low 36 bits are the target offset; bit 63 marks a bind.

## Typical walk: string → decision

1. Find the string: `grep -n 'jailbreak alert' data/strings/Arena.tsv` gives `0x1438980` (VM `0x101438980`).
2. Find its reference: `xref.py Arena 101438980` gives `0x1006793d0`.
3. Find the containing function and its callers: `callers.py Arena --fn 1006793d0` and `callers.py Arena LO HI`.
4. Read the gate conditions: `adis.py Arena 100678d80 1006793cc`.
5. Resolve indirect calls: `ipsw swift-dump` for conformance → witness table, then `wt.py` for the implementations.

## Notes

- IDA Pro 9.5 was used for browsing; the documented results do not depend on it.
- Swift method names and field metadata are stripped, so the roles of functions are inferred from imports, decoded strings and data flow. The docs mark each finding as confirmed or inferred.
