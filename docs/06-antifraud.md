# 06. Anti-fraud

## IMSI change confirmation (`AntiCheat` module)

Status: endpoints, states and flow types **confirmed** from decrypted strings and Swift metadata. Exact UI sequence **inferred**.

Location: ArenaEventKit, roughly `0x1130000`–`0x115a000` (`@(#)PROGRAM:AntiCheat PROJECT:Pods-1` at file offset `0x287A7FC`).

The module name is part of the symbol renaming. It contains no device checks. It implements the bank's SIM-swap protection: the backend detects that the subscriber's IMSI changed (iOS does not expose the IMSI to apps), and the app has to obtain the customer's confirmation.

```mermaid
stateDiagram-v2
    [*] --> Check: app session / dashboard
    Check --> NotRequired: IMSI_CHANGE_NOT_REQUIRED
    Check --> ConfirmationRequired: server flags IMSI change
    ConfirmationRequired --> Popup: arena:///dashboard/user_profile/confirm_required
    Popup --> Confirm: primaryButton
    Popup --> Reject: secondaryButton
    Confirm --> Verify: code / password<br/>AccusationConfirm.requestActionContext
    Verify --> Success: POST v1/imsi/confirmation<br/>ImsiConfirmationSuccess
    Verify --> Failed: IMSIConfirmationFailed
    Failed --> Verify: retry (limited attempts)
    Failed --> Helpdesk: attempts exhausted<br/>helpdeskContacts
    Reject --> Rejected: POST v1/imsi/confirmation/rejection
    NotRequired --> [*]
    Success --> [*]
```

| Element | Value |
|---|---|
| Endpoints | `v1/imsi/confirmation`, `v1/imsi/confirmation/rejection`, `v1/settings/confirmation` |
| States / events | `IMSI_CHANGE_NOT_REQUIRED`, `ImsiConfirmationSuccess`, `IMSIConfirmationFailed`, `ConfirmationRequiredSuccess`, `passcodeStatus` |
| Server-driven UI keys | `popup`, `title`, `message`, `description`, `primaryButton`, `secondaryButton`, `fields`, `flow`, `content`, `type` |
| Network types | `IntegrityCheckOperationClient`, `IntegrityOperationRequesting`, `IntegrityReviewOperationService` (all `NetCore.AuthorizedModelNetworkOperation`) |
| Attempt limit | `AttemptIntegrityRestrictionProviding` (`CaseIterable`, `RawRepresentable` enum) |

## Other server-side controls

| Indicator | Area |
|---|---|
| `v1/devices/untrusted-device-limits-instruction` | operation limits on untrusted devices |
| `fraud-questionnaire-alias` | anti-fraud questionnaire flow |
| `FraudSimulation`, `fraudSimulation` | customer education ("fraud simulation") |
| `DigitalRuble.AntiFraud.Title/Subtitle` | digital ruble anti-fraud notice |
| `cardsAntiFraudInsurance` | product (insurance) |

## App Attest

Not used by the banking code. The only `DCAppAttestService` user is **Yandex MapKit** (ArenaQuestKit, `YRTPlatformKeystoreImpl`, `maps/mobile/libs/runtime/attestation_storage`). It attests to Yandex's own map backend:

- methods `apple_app_attest` / `google_play_integrity`
- a `DUMMY_ATTESTATION_PROOF` / `DUMMY_APP_ATTEST_KEY_ASSERTION` fallback when attestation is unavailable

The main executable links `DeviceCheck.framework` but does not reference `DCAppAttestService` or `DCDevice`.
