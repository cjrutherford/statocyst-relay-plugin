# Statocyst Relay: security review packet (internal pass, slice 3.4)

Prepared for the external reviewer. Date: 2026-12-02. Plugin commits `84c77a9`, `5c93403`; desktop commits `fed6633`, `71f9dca` (statocyst repo, branch `fix/review-hardening`); spike CPace `4a4b675` (statocyst-relay repo).

## 1. Scope

| Component | Location |
|---|---|
| Jellyfin plugin (C#, net8.0 and net10.0): pairing, device CA, mTLS, connector lifecycle, admin API, config page | this repo, `src/Jellyfin.Plugin.StatocystRelay` |
| Wire protocol | `PROTOCOL.md` |
| Desktop relay client (TypeScript, Electron main) | statocyst repo, `apps/desktop-electron/src/main/relay/` and wiring in `main.ts`, `ipc.ts`, `protocol.ts` |
| CPace reference spikes (Kotlin, Swift, Node, .NET) that Phase 2 mobile clients will reuse | statocyst-relay repo, `spikes/s2-pake/` |
| Design and threat model | statocyst repo, `docs/relay-design.md` |

Out of scope: the control plane and broker (reviewed separately), mobile apps (Phase 2), Jellyfin itself.

## 2. Architecture and data flow

```mermaid
flowchart LR
  subgraph Client["Statocyst app (desktop / mobile)"]
    UI[Renderer: pairing UI] -->|IPC: host, code, name| Main[Main process: relay client]
    Main --> Store[(RelayStore: safeStorage)]
  end
  subgraph Cloud["Statocyst cloud"]
    CP[Control plane: DNS, ACME]
    Broker[Broker: SNI router, opaque TLS passthrough]
  end
  subgraph Home["User network"]
    Plugin[Jellyfin plugin: connector, TunnelMux]
    CA[(Device CA + registry)]
    JF[Jellyfin HTTP]
  end
  Main -- "TLS to host.tunnel.domain (ALPN statocyst-pair/1 or http/1.1)" --> Broker
  Broker -- "WebSocket tunnel, multiplexed streams" --> Plugin
  Plugin -- "connector auth, cert issuance" --> CP
  Plugin --> CA
  Plugin -- "X-Forwarded-For + per-process secret header" --> JF
```

Pairing: the app opens a TLS 1.3 stream end to end to the plugin (broker only sees ciphertext, SNI and the ClientHello ALPN), runs CPace with the 10-character code, binds it to the TLS exporter, confirms both sides, then submits a CSR. The plugin issues a client certificate from its device CA. Normal use: the app presents that certificate over mTLS; the plugin validates against the device CA only and checks the registry on every connection.

## 3. Assets, trust boundaries, threats

Assets: Jellyfin access (media, accounts), plugin identity key, device CA key, device private keys, pairing code, connector token.

Boundaries: (1) app to broker (untrusted network; broker is honest-but-curious, assumed able to tamper with or drop traffic); (2) broker to plugin (tunnel); (3) plugin to Jellyfin (loopback, secret header); (4) renderer to main process; (5) admin (Jellyfin elevated user) to plugin API.

| Threat | Mitigation | Residual |
|---|---|---|
| Broker or network MITM of pairing | CPace keyed by code, bound to the TLS exporter (RFC 9266 label `EXPORTER-Channel-Binding`, 32 bytes), SPKI pin stored on first pair | Code is 30 bits; online guessing bounded by arming plus lockout (F-01) |
| Online code guessing | 5 attempts per code, pairing armed only while an admin views the code, exponential cooldown (30 s doubling to 1 h), 4 concurrent sessions | About 15 guesses per hour worst case |
| Offline code guessing | PAKE: transcript yields no offline test | Relies on CPace security |
| Stolen device certificate | Revocation checked per connection (TLS resumption disabled), live connections closed | Certificate alone is useless without the key; key stored in safeStorage |
| Rogue device certificate | Own CA only, exactly two-element chain, clientAuth EKU, CSR proof of possession bound to the SPKI | |
| Remote client spoofing LAN | Per-process secret header stripped from clients; XFF sanitised; broker client IP must be public unicast; start-up self-test | Trusts broker for the claimed client IP |
| Resource exhaustion through tunnel | 32 streams, credit windows, ClientHello size cap, handshake timeouts, pairing cap | |
| Admin API abuse | `RequiresElevation` on all mutating and code endpoints | |
| Config page XSS | `textContent` only, http(s)-only link allowlist | |
| SSRF via control-plane URL | https required (http only for localhost), no userinfo, query or fragment, redirects disabled, 1 MiB response cap | Private IP literals are allowed for https |
| Key theft from disk | 0600 files in a 0700 directory created atomically; desktop fails closed on `basic_text` | Same-user malware |
| Renderer compromise | IPC validates types; key material never in status; relay fetch restricted to paired host | Renderer can use the session while it runs |

## 4. Protocol references

`PROTOCOL.md` (framing, pairing messages, tunnel). Normative external: draft-irtf-cfrg-cpace-20 (CPace-X25519-SHA512, Elligator2 map), RFC 9266 (tls-exporter), RFC 8446 (TLS 1.3), RFC 7748 (X25519). Statocyst additions: key confirmation tags (`HMAC-SHA256(MacKey, lv_cat(Y, AD))`, `MacKey = SHA512("CPaceMac" || sid || isk)`), channel identifier `CI = lv_cat("statocyst-relay/pair/v1", exporter)`, `SID = SHA256("statocyst-relay/pair/sid/v1" + lookup)[..16]`.

## 5. Crypto choices

- CPace over OPAQUE or SRP: balanced PAKE fits a one-shot code; small, specified, no server-side password file.
- TLS 1.3 only for pairing so the exporter exists and there is no downgrade; BouncyCastle server because .NET `SslStream` has no exporter API.
- P-256 for device CA and leaf keys; ECDSA availability on every platform keystore.
- Elligator2 map implemented as a branch-free field expression over 16 x 16-bit limbs (TweetNaCl style): fixed addition chains for `x^(p-2)` and `x^((p-1)/2)`, constant-time select, no BigInteger. The Legendre symbol is used directly as a field element. This covers C#, TypeScript, Kotlin and Swift; each checks 3000 random inputs against a test-only reference.
- Tag comparison via `CryptographicOperations.FixedTimeEquals` and `crypto.timingSafeEqual`.
- Serials: 16 random bytes, top bit cleared; leaves CA:FALSE.

## 6. What was tested

| Area | Reproduce |
|---|---|
| Plugin unit and property tests (136) | `RollForward=Major dotnet test tests/Jellyfin.Plugin.StatocystRelay.Tests` |
| Timing smoke (dudect-style Welch t-test, includes a known-leak control) | `STATOCYST_TIMING_TESTS=1 RollForward=Major dotnet test tests/Jellyfin.Plugin.StatocystRelay.Tests --filter CpaceConstantTime` |
| Desktop vitest and typecheck | `cd apps/desktop-electron && ../../node_modules/.bin/vitest run`; `node_modules/.bin/nx run desktop-electron:typecheck` |
| Desktop timing | `STATOCYST_TIMING_TESTS=1 vitest run src/main/relay/fieldct.spec.ts` |
| Cross-platform CPace vectors (Node, .NET, Kotlin, Swift) and channel-binding interop | `statocyst-relay/spikes/s2-pake/run-all.sh` |
| End to end plugin on Jellyfin 10.10.7 and 12.4 | `statocyst-relay/spikes/p1/run.sh 12.4` |
| ALPN parser | random and mutated ClientHello fuzz, every-truncation test, 1-byte-record DoS test |

Known limitations: the timing tests are statistical smoke tests on a shared machine, not proof; JIT and V8 may introduce data-dependent behaviour that the tests cannot see; limb arithmetic in JS and C# depends on the runtime not using variable-time multiplication; Kotlin and Swift were not timing-tested; no formal fuzzing of the HTTP head parser beyond existing tests; the iOS app path is untested here.

## 7. Findings

| ID | Severity | Component | Finding | Status | Commit |
|---|---|---|---|---|---|
| F-01 | High | Plugin pairing | Pairing always armed and code rotation on lock gave unlimited guesses at 30 bits | Fixed: arming, lockout backoff, session cap | `5c93403` |
| F-02 | Medium | Plugin storage | Identity and CA keys written then chmod'ed (world-readable window) | Fixed: atomic 0600 create, 0700 dir, tighten on open | `5c93403` |
| F-03 | Medium | Plugin mTLS | TLS session resumption could skip the revocation check | Fixed: `AllowTlsResume = false` | `5c93403` |
| F-04 | Medium | Plugin tunnel | Broker-supplied client IP unvalidated (loopback or private spoofs local; CR/LF in XFF) | Fixed: `UrlRules.NormalizeClientIp`, stream reset | `5c93403` |
| F-05 | Medium | Desktop storage | safeStorage `basic_text` backend reported available, so the relay key was effectively plaintext | Fixed: strict codec fails closed | `71f9dca` |
| F-06 | Medium | Both | Elligator2 used BigInteger with secret-dependent branches | Fixed: constant-time limb implementation | `84c77a9`, `fed6633` |
| F-07 | Low | Plugin | Connector HTTP client followed redirects and had no response cap | Fixed | `5c93403` |
| F-08 | Low | Plugin | Control-plane and broker URLs accepted userinfo, query, fragment | Fixed | `5c93403` |
| F-09 | Low | Plugin | ALPN parser quadratic on 1-byte records | Bounded by size cap and 10 s timeout; test added | `5c93403` |
| F-10 | Low | Desktop | Concurrent `pair` calls; code attempt spent when storage was unavailable | Fixed | `71f9dca` |
| F-11 | Low | Desktop | IPC coerced non-string input with `String()` | Fixed | `71f9dca` |
| F-12 | Low | Desktop | `STATOCYST_DEVTOOLS=1` enables devtools in packaged builds | Open (needs product decision) | |
| F-13 | Low | Plugin | `STATOCYST_RELAY_DEV=1` skips URL validation | Open, documented dev-only | |
| F-14 | Low | Plugin | Pairing tags have no role label (initiator vs responder) | Open; reflection is blocked by distinct message formats and SID/transcript ordering, flagged for review | |
| F-15 | Low | Plugin | Revoked SPKI can re-pair but stays inactive until re-registered | Open, functional only | |
| F-16 | Low | Plugin | https control-plane URLs may be private IP literals | Open | |
| F-17 | Low | Desktop | Other credential codecs (Jellyfin token) still accept `basic_text` | Open, outside relay scope | |

Severity counts: high 1, medium 5, low 11 (6 fixed, 5 open). Verified without findings: CSR key binding, serial entropy, leaf constraints, chain validation, revocation re-check after register, TLS 1.3 only plus exporter binding both sides, tag comparison, config page escaping, admin authorisation on 10.10.7 and 12.4, secret header stripping, no secrets in logs, pin check on every desktop connection including redirects, client certificate sent only to the relay host, `devOverrides` empty when packaged, plaintext store gated by `!isPackaged`.

## 8. Questions for the reviewer

1. Is a 30-bit code with about 15 guesses per hour acceptable, or should the code be longer or require explicit confirmation on the plugin side?
2. Is mixing the exporter into the CPace channel identifier plus the explicit confirmation tags sufficient binding, and should the tags carry role labels (F-14)?
3. Please review the constant-time claim for the limb arithmetic on the JIT-compiled targets (C#, V8) and the Kotlin and Swift ports.
4. Is trusting the broker for the client IP acceptable given the remote-policy downgrade it permits?
5. Is `AllowTlsResume = false` plus a per-connection registry check the right revocation model, or should short-lived leaf certificates be used instead?
6. Should the plugin reject private IP literals in https control-plane URLs outside dev mode?
7. Is a fixed device CA lifetime of 20 years with no rotation plan acceptable?

## 9. Addendum: song sharing (unauthenticated surface)

Song sharing adds the first surface reachable without a device certificate: `/s/*` on the tunnel (see PROTOCOL.md section 7). The TLS server now requests but does not require a client certificate; the path gate in `ShareHandler` is the only thing separating anonymous callers from Jellyfin, so it deserves reviewer attention. Anonymous non-`/s` requests are closed without a response. Mitigations: 256-bit random hashed tokens, atomic single use, hashed path-scoped sessions bound to one share, CSRF header plus origin check on the one state-changing anonymous call, per-IP failed-token rate limit, strict CSP, no token logging, and server-side ffmpeg transcode (no direct Jellyfin API exposure). Known gap: the certificate request does not advertise the device CA, so browsers holding client certs may show a picker.
