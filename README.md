# Statocyst Relay: Jellyfin plugin

Open-source Jellyfin plugin that connects out to the Statocyst Relay broker, terminates TLS for
`<id>.tunnel.<domain>` inside the plugin and forwards decrypted HTTP/1.1 to the local Jellyfin.

Status: Phase 0 / spikes S1 + S3 (static dev connectorToken, certificate from the control plane over ACME DNS-01, no mTLS, no pairing).

**Licence:** MIT or GPL-3.0 — undecided (no licence file yet).

## Layout

- `src/Jellyfin.Plugin.StatocystRelay` - plugin, multi-targeted: `net8.0` for Jellyfin 10.10.x, `net10.0` for Jellyfin 12.x
  - `Tunnel/` frame codec, credit flow control, mux, WebSocket-as-Stream adapter
  - `Http/` HTTP/1.1 head parser/validator and streaming forwarder
  - `RelayService.cs` hosted service (dial, TLS via `SslStream`, forward)
  - `CertStore.cs` persisted ECDSA P-256 identity key, CSR, chain storage, renewal time (2/3 lifetime, same key)
  - `CertificateClient.cs` `POST /v1/connectors/{id}/certificate` against the control plane
  - `RelayTrust.cs` `IStartupFilter`: real client IP from `X-Forwarded-For` only with the per-process secret header
  - `RelaySelfTest.cs` startup self-test; the tunnel stays closed if Jellyfin does not classify the test client as remote
  - `Tunnel/WindowTuner.cs` adaptive per-stream window (BDP style, up to 4 MiB) and per-tunnel cap
- `tests/Jellyfin.Plugin.StatocystRelay.Tests` - xUnit

## Build and test

```sh
dotnet build src/Jellyfin.Plugin.StatocystRelay -c Release   # both TFMs; -f net8.0 | -f net10.0 for one
dotnet test tests/Jellyfin.Plugin.StatocystRelay.Tests   # RollForward=Major: local box only has the .NET 10 runtime
```

The exit-test harness lives in the (closed) `statocyst-relay` repo under `spikes/s1/` (recommended-config matrix) and `spikes/s3/` (SWAG + Pebble end to end), both parameterised by `JF_TAG` (10.10.7 | 12.4).
