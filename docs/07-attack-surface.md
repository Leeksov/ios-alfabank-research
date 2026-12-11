# 07. Attack surface

## API

[`data/api_endpoints.tsv`](../data/api_endpoints.tsv) lists **738 unique relative endpoints** (format: `binary<TAB>path`), all recovered from decrypted strings. They are resolved against `https://avantura.quest/api/v1/`.

The largest groups:

| Prefix | Count | | Prefix | Count |
|---|---|---|---|---|
| `card-issue` | 19 | | `selfemployed` | 12 |
| `instalment-loan` | 17 | | `daily-pay` | 12 |
| `card2card` | 17 | | `brokerage` | 12 |
| `phone-transfer` | 16 | | `loyalty-boomerang` | 11 |
| `notification-center` | 13 | | `branches` | 11 |

Security-relevant endpoints:

| Endpoint | Purpose |
|---|---|
| `v1/imsi/confirmation`, `…/rejection` | SIM-swap confirmation |
| `v1/devices/untrusted-device-limits-instruction` | device trust limits |
| `v1/proxy-actualizer/proxy/data`, `…/by-login/` | proxy list |
| `v1/certificates/certificates`, `v1/certificates/` | client certificates |
| `v1/public-key/pc-key-excard`, `v1/public-key/pc-key-encard` | card-data encryption keys |
| `v1/code-word/key` | code word |
| `v1/consents/biom` | biometrics consent |

## Hosts

| Host | Role |
|---|---|
| `avantura.quest`, `api.avantura.quest` | API front domain |
| `alfa-mobile.alfabank.ru`, `online.alfabank.ru` | bank web / API |
| `testjmb.alfabank.ru` | test environment reference |
| `alfabank.servicecdn.ru`, `alfamobile.servicecdn.ru` | CDN |
| `pushserver.edna.id` | push provider |
| `techmetrics.ru` | telemetry |
| `lknpd.nalog.ru` | tax service (self-employed) |
| `proxy.mob*.maps.yango.{com,tech}` | Yandex/Yango map proxy |

## Entry points

- URL schemes `aid://`, `aarena://`; internal deeplinks `arena:///…` (for example `arena:///dashboard/user_profile/confirm_required`)
- Notification Service / Content extensions, Widget extension (app group `group.com.aarena.app.aw`)
- Silent push carrying proxy data

## Cryptography and keychain

- client certificate lifecycle: `signingBox.{makeCertificateRequestParams, storeCertificate, containsCertificate, verifyCertificate, removeCertificate}`, CSR generation (`-----BEGIN CERTIFICATE REQUEST-----`)
- `CallCertificateStore` / `call-certificate.cer`
- RSA keys with `rsaSymmetricPurpose`
- `GameServicePreferenceStore(keychainWrapper:accessGroup:)` for keychain-backed settings

## Embedded high-entropy tokens

Decrypted strings include a number of base64url-like tokens, for example:

| Token (prefix) | Binary | Offset |
|---|---|---|
| `Ux_H10BAlnF_b7NHk` | ArenaEventKit | IMSI module |
| `DjeZKpPncgxs…` | Arena | `0x13f3250` |
| `hsx0DRq8T_VQ…` | Arena | `0x144eff8` (proxy-mode screen) |
| `BJIR2n7Emfq1…` | ArenaQuestKit | `0x2764450` |
| `soUQ08hCLcOi…` | ArenaQuestKit | `0x26b3c58` |
| `cIW9sxMtALJT…` | ArenaProvidersKit | `0x4bece8` |
| `IVxF7xFKeSIY…`, `jTNS76w8eZzW…` | ArenaEventKit | IMSI module |

Their consumers have not been traced. Possible roles are client IDs, SDK keys or obfuscation salts. Treat each as unknown until its call site is analysed.
