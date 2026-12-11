# 01. App overview

## Sample

| Field | Value |
|---|---|
| Bundle ID | `com.aarena.app` |
| Display name | Arena |
| Version | 1.2.0 (1) |
| SDK / Xcode | iphoneos 26.2 / Xcode 26.2 |
| Encryption | FairPlay removed (`cryptid 0`, third-party decryption) |
| URL schemes | `aid`, `aarena`; internal deeplinks `arena:///…` |
| Queried schemes | `tg`, `yandexnavi`, `yandexmaps`, `fb`, `sbpay`, `revolut`, … |

## Why it is Alfa-Bank

Nothing in the plain `strings` output says so: the identifying literals are all obfuscated (see [02](02-string-obfuscation.md)). After decoding:

- product names: `AlfaPay`, `AlfaPay-BLE`, `Alfa proxy`, `DigitalRuble.*`, `Bank.Accessibility.ProductView.*`
- hosts: `alfa-mobile.alfabank.ru`, `online.alfabank.ru`, `testjmb.alfabank.ru`, `alfabank.servicecdn.ru`, `alfamobile.servicecdn.ru`
- 738 retail-banking endpoints (`card2card`, `phone-transfer`, `brokerage`, `instalment-loan`, …)
- legacy ObjC settings keys with the `AB` prefix: `ABSettingsAccessorJailbrokenAlertShown`, `ABSettingsPinLength`, `ABIsFastLoginEnabled`

The API is reached through a front domain, `avantura.quest` (`https://avantura.quest/api/v1/`, `api.avantura.quest`).

## Symbol renaming

Swift module, type and protocol names are systematically replaced with game vocabulary. Swift reflection field names and method names are stripped. Examples:

| Renamed | Actual role |
|---|---|
| `AntiCheat` (module) | IMSI / SIM-swap confirmation |
| `GameServices.CaseServiceResultHandler` | jailbreak detector |
| `LegacyInvestigatorIdentityCheck` | `LAContext` (biometrics / passcode) wrapper |
| `AccusationConfirm` | OTP / password confirmation flows |
| `NetCore` | networking layer |
| `OutcomeScreen.OutcomeCaseSummaryRecord(amount:direction:status:…)` | operation result screen |

Third-party SDK symbols are left intact: Firebase, Crashlytics, Sentry, Yandex MapKit, OpenSSL, AppAuth, SDWebImage. They make useful anchors.

## Binaries

| Binary | Size | Contents |
|---|---|---|
| `Arena` | 24 MB | app shell, launch sequence, jailbreak alert decision |
| `ArenaCoreKit` | 55 MB | `NetCore`, TLS pinning, proxy handling, jailbreak detector |
| `ArenaEventKit` | 55 MB | feature modules, including `AntiCheat` (IMSI) |
| `ArenaAnalyticsKit` | 26 MB | UI kit, analytics, Firebase/Crashlytics |
| `ArenaQuestKit` | 43 MB | Yandex MapKit (App Attest), OpenSSL |
| `ArenaSharedKit` | 6.7 MB | Sentry and shared code |
| `ArenaProvidersKit`, `ArenaServicesKit` | 5–6 MB | feature modules |
| 3 app extensions | 4–6 MB | notifications, widget |
