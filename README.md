# Statocyst Relay: Jellyfin plugin

Open-source Jellyfin plugin that connects out to the Statocyst Relay broker, terminates TLS for
`<id>.tunnel.<domain>` inside the plugin and forwards decrypted HTTP/1.1 to the local Jellyfin.

Use the stable catalog for manual linking or the beta catalog for account sign-in. A complimentary relay grant works with either catalog.

**Licence:** GPL-3.0. See [LICENSE](LICENSE).

## Install

Supported: Jellyfin 10.10.x and 12.x (10.11 is untested). Each Jellyfin generation has its own build (.NET 8 vs .NET 10); the repository manifest lists both and Jellyfin picks the right one by `targetAbi`.

1. In Jellyfin → Dashboard → Plugins → Repositories, add **one** catalog.
   - Stable (manual linking) — `https://raw.githubusercontent.com/cjrutherford/statocyst-relay-plugin/main/manifest.json`
   - Beta (account sign-in) — `https://raw.githubusercontent.com/cjrutherford/statocyst-relay-plugin/main/manifest-beta.json`
2. Install **Statocyst Relay** from the catalog and restart Jellyfin. For account sign-in, confirm v0.2.0-beta.1 or later (0.2.0.102 on Jellyfin 10.10 or 0.2.0.103 on 12 for that beta).
3. Open the plugin settings and enable the relay. Choose the path for your catalog.
   - Beta — select **Sign in with statocyst.app**, open the approval link and confirm the code using the invited account. Use the same account in the app.
   - Manual fallback — copy the plugin's link code to [Relay → Servers](https://relay.statocyst.app/servers). Once connected, use a separate device pairing code in the app.
4. In Statocyst, check Settings → Jellyfin. Sign in to Jellyfin if prompted, sync and play a song. For a beta grant, verify **Complimentary** on the relay dashboard before troubleshooting a disconnected server.

Manual install: unzip the release zip for your Jellyfin version into `<config>/plugins/StatocystRelay_<version>/` and restart.

## Releasing

`scripts/package.sh <version>` (env `REPO=owner/statocyst-relay-plugin`) publishes both builds, zips only the plugin dll and `BouncyCastle.Cryptography.dll`, writes `dist/*.zip` and updates `manifest.json` (MD5 checksums, GitHub release asset URLs). Pushing a tag `v<version>` runs `.github/workflows/release.yml`: tests, packaging, GitHub release, and a commit of `manifest.json` to the default branch (chosen over GitHub Pages as the simpler option). Manifest versions are `<version>.0` (10.10 build) and `<version>.1` (12 build) so that Jellyfin 12 prefers the 12 build. Metadata lives in `build.yaml`.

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

## Direct sharing (no relay needed)

If Jellyfin is already reachable on a public HTTPS DNS name, any Jellyfin user can create single-use song links without the relay or a subscription. Links look like `https://<your host>/StatocystShare/<token>` and are served by the plugin on Jellyfin's own address.

- Set **Public URL** on the plugin page (Song sharing) if Jellyfin is behind a proxy under another name; otherwise the plugin uses Jellyfin's published server URL, then the address the sender connected with (https and a public DNS hostname only: no IP addresses, `localhost`, single labels, `.local`, `.lan`, `.home.arpa`, `.internal`, `.localdomain`). With none of these, creating a link fails with `no_public_url`.
- The plugin does not do DNS lookups. It only checks that the name looks public; whether it really is reachable is up to your network.
- Behind a reverse proxy, add the proxy to Jellyfin's KnownProxies so rate limiting sees real client addresses and Jellyfin sees the https scheme.
- The existing "Allow song sharing" switch turns off both relay and direct links. API and protocol: PROTOCOL.md section 8.

## Sign in with statocyst.app, and the beta channel

On the plugin page, "Sign in with statocyst.app" runs a device flow against Optimistic Tanuki (shows a code and an Open button), links this server to your account at the relay, and lets the app pair without a code (see PROTOCOL.md section 9). "Sign out / unlink account" only clears the local link. The manual link code still works.

Beta builds: add the repository `https://raw.githubusercontent.com/cjrutherford/statocyst-relay-plugin/main/manifest-beta.json`. A tag `vX.Y.Z-beta.N` creates a GitHub pre-release and updates `manifest-beta.json` only; stable tags are unchanged. Jellyfin versions are four numeric parts, so a beta maps to `X.Y.Z.(100 + 2*N + REV)` where REV is 0 (10.10 build) or 1 (12 build): `v0.3.0-beta.1` becomes `0.3.0.102` / `0.3.0.103`. A beta therefore sorts above the stable `X.Y.Z.0/1` of the same number but below the next stable release `X.Y.(Z+1)`. To cut one: `git tag v0.3.0-beta.1 && git push origin v0.3.0-beta.1`.
