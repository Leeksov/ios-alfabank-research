# 02. String obfuscation

Status: **confirmed, fully reversed**.

## Storage format

Each literal is emitted as a statically initialised Swift array object in `__DATA`:

```
offset  size  field
+0x00   16    zero header (isa + refcount, filled by swift_initStaticObject)
+0x10   8     count
+0x18   8     capacityAndFlags = 2 * count
+0x20   2*n   UInt16 elements
```

Each element carries one byte of UTF-8:

```
byte = (elem >> 3) & 0xFF
```

The low 3 bits and the top 5 bits are random filler, so identical strings produce different arrays. There is no key.

## Runtime path

```mermaid
sequenceDiagram
    participant C as Caller
    participant RT as swift_initStaticObject
    participant D as Decoder (per module)
    participant S as Swift String
    C->>RT: metadata([UInt16]), &static_object
    RT-->>C: array reference
    C->>D: array
    loop for each element
        D->>D: ldrh w, [x], #2<br/>lsr w, w, #3<br/>strb
    end
    D->>S: String(decoding: bytes, as: UTF8.self)
    S-->>C: (x0, x1) String
```

Each module links its own copy of the decoder:

| Module | Decoder |
|---|---|
| ArenaEventKit | `0x11140c` |
| ArenaCoreKit | `0x5d3c` |

Call sites look like this (ArenaEventKit, IMSI endpoint):

```asm
adrp  x1, 0x31ed000
add   x1, x1, #0xf20        ; static [UInt16] object -> "v1/imsi/confirmation"
bl    _swift_initStaticObject
bl    0x11140c              ; decode
```

## Recovery

The header shape (`16 x 0`, `count`, `2 * count`) is distinctive. That means the strings can be recovered by scanning the file, without disassembling anything. `tools/scanstr.py` keeps candidates that decode to at least 90% printable UTF-8.

| Binary | Strings |
|---|---|
| ArenaCoreKit | 25,933 |
| ArenaEventKit | 15,579 |
| ArenaAnalyticsKit | 10,803 |
| Arena | 9,363 |
| ArenaQuestKit | 6,925 |
| ArenaProvidersKit | 3,075 |
| ArenaSharedKit | 2,447 |
| ArenaServicesKit | 2,387 |
| NotificationService / Content, Widget | 2,073 / 2,063 / 1,856 |

Output: [`data/strings/`](../data/strings).

## Notes

- This is obfuscation, not encryption: a fixed shift, no key, and the same decoder everywhere.
- Short Swift strings (15 bytes or fewer) that the compiler would normally inline as immediates are also routed through this scheme, which is why `movk`-encoded literals are almost absent from app code.
- Third-party SDKs are not obfuscated.
