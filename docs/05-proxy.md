# 05. Proxy handling

Two unrelated mechanisms share the word "proxy".

## Proxy / MITM detection

Status: detection call **confirmed**. Mode switch **inferred** from UI strings.

ArenaCoreKit `0xcf37c`:

```
settings = CFNetworkCopySystemProxySettings()
proxies  = CFNetworkCopyProxiesForURL(url, settings)
proxy configured  ->  "Proxy mode is detected"
```

The main binary contains a dedicated screen for this state (decrypted strings around `0x144ebd8`; Russian UI text, translated here):

| String (translated) | Role |
|---|---|
| "Why did I end up here?" | title |
| "Most likely Charles/Proxyman/etc. is enabled." | explanation |
| "What is this for?" / "To test the mode-switching mechanism." | FAQ |
| "How do I get back to normal mode?" / "Tap 'Go to 🅰️' on the main screen." | exit |

```mermaid
stateDiagram-v2
    [*] --> Normal
    Normal --> ProxyMode: system HTTP(S) proxy configured
    ProxyMode --> Normal: user taps "Go to 🅰️"
    ProxyMode: Proxy mode screen\n"Charles/Proxyman/etc."
```

Limitation: only the configured system proxy is inspected. Interception through a VPN profile, a transparent proxy or a hooked network stack is not covered by this check (pinning still applies, see [04](04-tls-pinning.md)).

## Server-managed proxies ("Alfa proxy")

Status: **confirmed** from log strings and endpoints (`0x1935d0`…).

```mermaid
flowchart LR
    SP["silent push"] --> PD
    EP["GET v1/proxy-actualizer/proxy/data<br/>/v1/proxy-actualizer/proxy/data/by-login/"] --> PD
    PD["proxy list<br/>cached: com.arena.app.key.proxyData"] --> HC{"health check"}
    HC -- ok --> SEL["selected proxy<br/>'proxy was selected with address'"]
    HC -- fail --> RST["'active proxy was reset'"] --> HC
    SEL --> NET["NetCore traffic"]
```

This lets the bank move clients to alternative ingress points if the primary hosts are blocked. It is a resilience feature, not a security control. The `ProxyDebug` tag also appears around the public feature-flag storage.
