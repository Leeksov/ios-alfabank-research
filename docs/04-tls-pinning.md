# 04. TLS pinning

Status: design **confirmed**. Evaluation path partially traced.

Code region: ArenaCoreKit `0x15b000`–`0x194000`.

## Design

```mermaid
sequenceDiagram
    participant App
    participant Store as sf.pinningSecureStorage<br/>(keychain, key PinningPayloadKey)
    participant Cfg as Pinning config endpoint
    participant Srv as API host
    App->>Cfg: fetch config<br/>trust = embedded anchors only
    Cfg-->>App: { payload: base64, signatures: [base64] }
    App->>App: SecKeyVerifySignature<br/>RSA PKCS#1 v1.5 SHA-256
    alt signature valid and pinnedDomains not empty
        App->>Store: persist payload
    else invalid
        App-->>App: PinningError.*
    end
    App->>Srv: request
    Srv-->>App: server trust
    App->>App: SecTrustEvaluateWithError<br/>SecTrustCopyCertificateChain / SecTrustCopyKey
    App->>App: compare key with pinnedDomains[domain].publicKeys
    alt mismatch
        App-->>App: post SSLPinningMiddlewareErrorNotification<br/>SSLCertificate.Error.*
    end
```

## Components

**Bootstrap anchors** (`0x15b444`–`0x15b78c`, `0x1848ec`, `0x184958`)

Three embedded DER certificates (decoded strings referenced at `0x15bdb4`, `0x15bdcc`, `0x15bde4`):

- a DigiCert intermediate
- DigiCert High Assurance EV Root CA
- Apple Public EV Server CA

These are loaded with `SecCertificateCreateWithData` and applied with `SecTrustSetAnchorCertificates` and `SecTrustSetAnchorCertificatesOnly`, so the system trust store is not consulted for those connections.

**Signed pin set**

```json
{
  "payload": "<base64 JSON>",
  "signatures": ["<base64>", "..."]
}
```

```json
{
  "pinnedDomains": [
    { "domain": "…", "publicKeys": ["…"] }
  ]
}
```

| Error | Meaning |
|---|---|
| `PinningError.NotBase64EncodedPayload` | payload not base64 |
| `PinningError.DecodingError` | JSON decode failed |
| `PinningError.PayloadValidation.EmptyPinnedDomains` | empty pin set rejected |
| `PinningError.SignaturesValidation.NoSignatures` | no signatures |
| `PinningError.SignaturesValidation.NotBase64EncodedSignatures` | malformed signature |
| `PinningError.SignaturesValidation.UnsuccessfulSignaturesValidation` | no signature verified |

**Signature verification** (`0x17336c`–`0x1735e4`): base64-decodes the payload and the signatures, creates an RSA key (`kSecAttrKeyTypeRSA`) and calls `SecKeyVerifySignature` with `kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256`.

**Verification key (probable)**: an embedded RSA-4096 SubjectPublicKeyInfo (`MIICIjANBgkq…`, decoded string `0x309ec80`). It is exposed by a lazy static (getter `0x130ba20`, initialised from `0x132c640`) placed next to `CertificatesProvider` and `unable to parse root certificate`. The link to the verification call site has not been traced yet.

## Notes

- Pins are delivered from the server and can be rotated without an app update; the signature stops a MITM from injecting its own pins.
- An empty pin set is rejected, which closes the "serve `[]` to disable pinning" downgrade.
- `NSURLAuthenticationChallenge` handling sits around `0x16d688`; the per-request comparison has not been fully decompiled yet.
