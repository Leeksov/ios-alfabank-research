# 08. Assessment

There is no commercial RASP (Promon, Guardsquare, Appdome, Talsec, Zimperium, Verimatrix, Digital.ai and others were all checked). Client-side protection is in-house and built to **detect and inform**. Enforcement is left to the backend.

| Control | Present | Notes |
|---|---|---|
| Jailbreak detection | yes | broad and current lists (rootless `/var/jb`, bypass tweaks), five check types; **advisory response** |
| Hook / instrumentation detection | partial | loaded-image name matching only; no inline-hook, trampoline, Frida port or thread checks |
| Anti-debugging | no | only crash SDKs look for a debugger, and only to disable themselves |
| Code integrity / re-sign detection | no | no signature, team ID or provisioning checks |
| String obfuscation | yes | universal but keyless (`>> 3`) |
| Symbol obfuscation | yes | renamed Swift modules and types; reflection names stripped |
| TLS pinning | yes | signed, rotatable SPKI pin set, custom anchors, empty set rejected |
| Proxy detection | yes | system proxy settings only |
| App Attest / DeviceCheck | no | only inside Yandex MapKit |
| Server-side anti-fraud | yes | IMSI confirmation, untrusted-device limits |

## Weak points

1. **Advisory jailbreak response.** Detection result only drives a one-time alert, gated by an `LAContext` availability check and a feature flag.
2. **Single choke point.** All checks resolve through one protocol witness (`CaseServiceResultEnvelope`) and plain API calls. There are no redundant or inline checks and no self-integrity.
3. **No anti-debug and no integrity checks.** Nothing detects a re-signed or modified bundle, or an attached debugger.
4. **Name-based injection detection.** Renamed or in-memory-only instrumentation does not match the image-name list.
5. **Weak string protection.** A fixed shift with no key; one static scan recovers everything.

## Strong points

1. **Pinning design.** Server-signed (RSA-4096 probable), rotatable pins with dedicated bootstrap anchors and rejection of empty pin sets.
2. **Server-side controls.** SIM-swap confirmation and device trust limits do not depend on client integrity.
3. **Wide jailbreak coverage.** Detection includes current rootless jailbreaks and known bypass tweaks (Shadow, ABypass, FlyJB, Liberty).

## Open items

- [ ] Decompile `0x11eea4` (closure dispatcher) and the stage-4 throwing call
- [ ] Trace per-request pin comparison (`NSURLAuthenticationChallenge` handler, ~`0x16d688`)
- [ ] Confirm the RSA-4096 key at `0x309ec80` is the pinning-config signer
- [ ] Trace consumers of embedded high-entropy tokens
- [ ] Locate the pinning-config endpoint
