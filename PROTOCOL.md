# Statocyst Relay: device pairing and mTLS protocol (v1)

Implemented by `Pairing/` and `Devices/` in this plugin. Reference client: `statocyst-relay/spikes/p1/client.mjs` (Node). Test vectors for the
CPace layer: `tests/Jellyfin.Plugin.StatocystRelay.Tests/vectors/vectors.json` (draft-irtf-cfrg-cpace-20 Appendix B.1 plus Statocyst cases).

## 1. Transport

The app opens TCP to `<id>.tunnel.<domain>:443` and starts TLS with SNI `<id>.tunnel.<domain>`. The plugin looks at the ClientHello ALPN list:

| ALPN offered | Endpoint |
| --- | --- |
| contains `statocyst-pair/1` | pairing endpoint (this document). TLS 1.3 only, server-auth only (no client certificate). |
| anything else, or none | mTLS endpoint: a client certificate issued by this plugin's device CA is required before any HTTP is forwarded. |

Pairing TLS rules for the app: TLS 1.3 only (offer nothing lower); verify the server certificate chain and hostname with the system/public roots
as usual (it is the ACME certificate); offer ALPN exactly `statocyst-pair/1`; on any failure abort without retrying with another ALPN.

**Channel binding** `cb` = RFC 9266 `tls-exporter` = TLS exporter with label `EXPORTER-Channel-Binding`, empty context, length 32
(Node: `socket.exportKeyingMaterial(32, 'EXPORTER-Channel-Binding', Buffer.alloc(0))`; Android: Conscrypt `exportKeyingMaterial`; iOS:
Network.framework `sec_protocol_metadata_create_secret`). Both ends compute it from their own TLS session; a MITM terminating TLS itself gets a different value and the exchange fails.

## 2. Pairing code

Shown as `XXXX-XXXXXX` (10 characters, Crockford base32 alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`). The app normalises input: upper-case, drop `-` and spaces,
map `O`->`0`, `I` and `L`->`1`; anything else outside the alphabet is invalid. `lookup` = first 4 characters, `secret` = last 6 (ASCII).
Single use, valid 10 minutes, 5 attempts (counted when message 1 arrives); the code is replaced when consumed, locked, expired or on request.

- `PRS` = the 6 secret characters, ASCII bytes.
- `sid` = first 16 bytes of `SHA-256("statocyst-relay/pair/sid/v1" || lookup)` (lookup as 4 ASCII bytes).
- `CI` = `lv_cat("statocyst-relay/pair/v1", cb)`; `lv_cat` = each part prefixed with its length as LEB128 (draft `prepend_len`), concatenated.
- Suite CPace-X25519-SHA512 (draft-20), initiator/responder transcript. `ADa` = SHA-256 of the device public key SPKI (32 bytes, DER SubjectPublicKeyInfo of the P-256 key
  the app will request a certificate for). `ADb` = SHA-256 of the plugin identity key SPKI (32 bytes; **this is the pin**).
- `ISK`, `mac_key = SHA-512("CPaceMac" || sid || ISK)`, `Ta = HMAC-SHA256(mac_key, lv_cat(Ya, ADa))`, `Tb = HMAC-SHA256(mac_key, lv_cat(Yb, ADb))`.
- Abort if an X25519 output is all zero.

## 3. Messages (inside the TLS application data)

Every message is `u32 big-endian length | payload`. `payload[0]` is the message type. Limits: length 1..256 for messages 1 to 4, 1..16384 for 5 to 7; anything else closes the connection.

| # | Dir | Payload | Notes |
| --- | --- | --- | --- |
| 1 | app -> plugin | `01 \| Ya(32) \| ADa(32)` = 65 bytes | The attempt is spent on receipt. |
| 2 | plugin -> app | `02 \| Yb(32) \| ADb(32) \| Tb(32)` = 97 bytes | App: if it already holds a pin, abort when `ADb` differs. Verify `Tb`; **if it does not verify, close the connection and do not send message 3.** |
| 3 | app -> plugin | `03 \| Ta(32)` = 33 bytes | |
| 4 | plugin -> app | `04 \| status` = 2 bytes | status: `0` ok, `1` confirmation failed, `2` code refused (locked, consumed, expired or lost a race), `3` protocol error. Message 4 with status `2` or `3` may also arrive instead of message 2. After status `0` the app stores `ADb` as the plugin pin. |
| 5 | app -> plugin | `05 \| JSON` | `{"name": "<1..64 chars>", "csr": "<base64 DER PKCS#10>"}` |
| 6 | plugin -> app | `06 \| JSON` | success, see below; the plugin then closes. |
| 7 | plugin -> app | `07 \| JSON` | `{"code": "<error>", "message": "<text>"}`; the plugin then closes. |

The code is consumed when message 3 verifies (before message 5), so a failed enrolment needs a new code.

CSR rules: PKCS#10 DER, public key ECDSA P-256 (namedCurve prime256v1), signature ecdsa-with-SHA256 (valid proof of possession), subject and requested extensions are ignored.
The plugin requires `SHA-256(SPKI of the CSR key) == ADa` that CPace authenticated.

Message 6 JSON: `{"deviceId": "<32 hex>", "deviceCert": "<base64 DER>", "deviceCaCert": "<base64 DER>", "pluginSpkiSha256": "<64 hex, == ADb>", "notAfter": "<ISO 8601>"}`.
The app stores the device private key, `deviceCert`, `deviceCaCert` (informational; it is **not** a trust root for the server), and the pin.

Message 7 error codes: `bad_request` (not message 5 or malformed JSON/name), `csr_invalid` (unparseable or bad signature), `csr_key_unsupported` (not P-256), `csr_key_mismatch` (CSR key differs from the CPace device identity).

The plugin closes the stream after message 4 (status != 0), 6 or 7, or after 30 seconds in total.

## 4. Device certificate

Issued by the plugin's device CA (ECDSA P-256, created on first run): serial 128-bit random, validity 1 year (notBefore 5 minutes in the past), subject `CN=<deviceId>`, no SAN,
keyUsage digitalSignature, EKU clientAuth, basicConstraints CA:FALSE. Renewal (later phase) is a repeat of the pairing CSR flow over the mTLS channel.

## 5. After pairing: mTLS

Connect with any ALPN other than `statocyst-pair/1` (use `http/1.1`), present the device certificate, and verify the server:
the chain/hostname as usual **and** `SHA-256(SPKI of the leaf certificate) == pluginSpkiSha256` (the pin; it survives certificate renewal because the plugin keeps its identity key).
A TLS 1.3 client completes its handshake before the server has judged its certificate, so a rejected or revoked certificate shows up as a TLS alert / connection reset on the first read, never as an HTTP response.
Revoking a device in the plugin closes its live connections immediately.
The server's CertificateRequest advertises the device CA as the only acceptable CA name (`SslCertificateTrust` with `sendTrustInHandshake`; verified with `openssl s_client`: "Acceptable client certificate CA names: CN = Statocyst Relay Device CA"), so a browser holding unrelated client certificates does not show a certificate picker on `/s/*` links. The CA subject is the constant `CN=Statocyst Relay Device CA` (no host, user or install data). The list is a hint only: the handshake callback still validates against the CA and the registry. Pairing (ALPN `statocyst-pair/1`) does not use a CertificateRequest and is unchanged.

## 6. Admin API (Jellyfin admin token, `X-Emby-Token`)

- `GET /StatocystRelay/Pairing/Code` -> `{"code":"K7QD-M2X9PW","expiresAt":"...","attemptsLeft":5,"generation":1}`; `POST` same path rotates the code.
- `GET /StatocystRelay/Devices` -> `[{"id","name","spkiSha256","pairedAt","lastSeen","certNotAfter","connections"}]`; `DELETE /StatocystRelay/Devices/{id}` -> 204 / 404.

## 7. Song sharing

A paired device can create a single-use link to one audio track. The recipient needs no certificate, no account and no app.

**mTLS exception.** The tunnel TLS server requests a client certificate but does not require one. A connection without a valid, unrevoked device certificate is anonymous and may reach only `/s/*`; any other request on it is closed silently (stream reset, no HTTP response). Invalid or revoked certificates are treated as anonymous. `/s/*` is never forwarded to Jellyfin.

**Sender API (device certificate, `X-Emby-Token` of the Jellyfin user).**

- `POST /StatocystRelay/Shares` with `{"itemId":"<audio item id>","expiresInHours":1..720}` (default 168). Returns `201 {"id","url","expiresAt"}`. The `url` is `https://<id>.tunnel.<domain>/s/<token>` and is shown only once. Errors: 401 no token, 403 token invalid or user cannot access the item or sharing is off, 400 bad body, 429 over 20 shares per hour per device.
- `GET /StatocystRelay/Shares` returns the shares owned by the Jellyfin user in `X-Emby-Token` (so they survive re-pairing a device); without a valid token it falls back to shares created by this device. Records written before owner tracking are matched by creating device until the owner is backfilled: `[{"id","itemId","title","artist","createdAt","expiresAt","consumedAt","status":"active|played|expired"}]`.
- `DELETE /StatocystRelay/Shares/{id}` revokes (204, or 404 if not owned by this user, or by this device for ownerless legacy records).
- Admin (Jellyfin admin token, via Jellyfin): `GET /StatocystRelay/Shares/All`, `DELETE /StatocystRelay/Shares/All/{id}`; `GET/POST /StatocystRelay/Sharing` toggles the feature.

**Token.** 32 random bytes, base64url (43 chars). Only the SHA-256 of the token text is stored. Compare is constant time. Unknown, used, expired and revoked tokens all return the same 404.

**Recipient flow.** `GET /s/<token>` shows a tap page (title, artist, Open Graph tags, no media URL) and never consumes. `POST /s/<token>/play` consumes the token atomically (first caller wins) and sets `sc_<shareid>=<session>; Path=/s/; Max-Age=14400; HttpOnly; Secure; SameSite=Strict`. The session is stored hashed and is bound to that one share. With the cookie, `GET /s/<token>` shows the player, `GET /s/<token>/stream` serves about 192k AAC (m4a, Range supported) and `GET /s/<token>/art` the cover. No download or browsing.

**Streaming while transcoding.** The first `POST .../play` starts one ffmpeg per item (a second share of the same item joins it; at most 2 ffmpeg run at once). One decode feeds two outputs: a fragmented MP4 (`frag_duration` 1 s, `empty_moov`, `default_base_moof`) that is written as it is produced, and the faststart MP4 that becomes the cache file. While the cache file does not exist, `GET /s/<token>/stream` is served from the growing fragmented file as `200`, `Content-Type: audio/mp4`, `Accept-Ranges: none`, no `Content-Length`, `Connection: close`; first bytes arrive within about a second (measured 66-72 ms after play on a 12 minute track; the full transcode took 7-8 s). A `Range` request in that window, including Safari's `bytes=0-1` probe, also gets this 200 rather than waiting. Once the cache file exists, every stream request gets normal `206`/`416` ranges against it. `GET /s/<token>/status` (session cookie) returns `{"seekable":bool}`; the player page polls it and, when true, reloads the stream at the same position (one short glitch) so seeking works. Tradeoffs: a ranged 206 against the growing file was rejected because its final size is unknown and a guessed `Content-Range` total breaks players; ADTS AAC was rejected because Safari and iOS handle it poorly and it carries no duration. Known risk: a browser that refuses a non-ranged 200 for `audio/mp4` (not verified on Safari/iOS from the test rig) falls back to starting at transcode end, because the player retries through `/status`. A transcode with no connected reader and no `/play` for 60 s is killed, and every transcode has a 15 minute limit; the live file is deleted when the transcode ends.

**Deep link.** After the share is consumed the player page (never the tap page or its Open Graph tags) shows "Open in Statocyst" with `statocyst://track/<itemId>?host=<url-encoded tunnel hostname>`; `POST .../play` returns the same link in `X-Statocyst-Open` so the tap page can reveal it without a reload. "Get Statocyst" is the single constant `ShareLimits.GetStatocystUrl`.

**CSRF.** `POST .../play` requires `X-Statocyst-Share: 1` and a same-origin `Origin` (or `Sec-Fetch-Site: same-origin`).

**Hardening.** Failed-token attempts are rate limited per client IP (from `X-Forwarded-For` set by the broker). Responses carry a strict CSP (self only, no inline), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`. Share traffic flows through the tunnel and counts toward bandwidth.

## 8. Direct sharing

Direct sharing lets a user whose Jellyfin is **already reachable on a public HTTPS DNS name** share single-use song links for free: no relay, no subscription, no device certificate. The plugin serves the recipient pages on Jellyfin's own address. It reuses the §7 handler unchanged: the same share store and token rules (hash only, constant-time compare, atomic single-use consume, identical 404 for unknown/used/expired/revoked), the same cookie session, CSRF rule, CSP and headers, live fragmented-MP4 to faststart streaming, rate limit on failed tokens and deep link. A share is either `relay` or `direct` (`ShareRecord.Mode`, default `relay` for records written before this feature); a token of one mode is not found on the other mode's route.

**Recipient routes** (on Jellyfin's normal ASP.NET pipeline, anonymous, under Jellyfin's base path if any): `GET /StatocystShare/<token>`, `POST /StatocystShare/<token>/play`, `GET /StatocystShare/<token>/stream`, `/art`, `/status`, plus `/StatocystShare/_/player.js|css`. The prefix cannot collide with the Jellyfin web client (`/web`, `/Items`, ...). The session cookie is `sc_<shareid>=...; Path=<basePath>/StatocystShare/; Max-Age=14400; HttpOnly; Secure; SameSite=Strict`. `POST .../play` needs `X-Statocyst-Share: 1` and an `Origin` equal to `https://<Host as Jellyfin saw it>` or to the configured public host (a reverse proxy may rewrite Host), or `Sec-Fetch-Site: same-origin`. The deep link is `statocyst://track/<itemId>?host=<Jellyfin public host>` (host of the Public URL / PublishedServerUrl when set, else the request Host). Failed-token rate limiting keys on the client address Jellyfin resolved (`HttpContext.Connection.RemoteIpAddress`, which honours the admin's KnownProxies); `X-Forwarded-For` is never read by this code.

**Sender API** (authentication: the Jellyfin user's token in the `Authorization: MediaBrowser ... Token="..."` header, also accepted as `Bearer` or `X-Emby-Token`; verified against Jellyfin's `/Users/Me`; Jellyfin's own authorization is not required for these actions):

- `POST /StatocystRelay/DirectShares` `{"itemId","expiresInHours":1..720}` -> `201 {"id","url","expiresAt"}` (the url is shown once). Errors: 400 bad body, 401 missing/invalid token, 403 sharing off or the user cannot access the item, 409 `{"error":"no_public_url"}`, 429 over 20 shares per hour per Jellyfin user, 502 Jellyfin unreachable.
- `GET /StatocystRelay/DirectShares` -> this user's shares `[{"id","itemId","title","artist","createdAt","expiresAt","consumedAt","status","mode":"direct"}]`.
- `DELETE /StatocystRelay/DirectShares/{id}` -> 204 / 404 (not this user's).
- `GET /StatocystRelay/DirectShares/Info` -> `{"enabled":bool,"baseUrl":string|null,"reason":null|"no_public_url"|"sharing_disabled"}`. This lets the app decide whether to offer the menu item.

The owner of a direct share is the Jellyfin user id (`ShareRecord.UserId`; `DeviceId` holds `user:<id>` so the per-owner creation count reuses the store).

**Link base URL**, first match wins:

1. Plugin setting "Public URL" (`PluginConfiguration.PublicUrl`), if set. Must be https (saved only if so).
2. Jellyfin's PublishedServerUrl (`JELLYFIN_PublishedServerUrl`, else an `all=`/`external=` entry of the network settings), if https.
3. Derived from the request: the scheme as Jellyfin sees it must be `https` (Jellyfin applies forwarded-proto for known proxies itself), and the host must be a public-looking DNS name: not an IP literal, not `localhost`/`*.localhost`, not a single label, not `*.local`, `*.lan`, `*.home.arpa`, `*.internal`, `*.localdomain`, labels of letters, digits and hyphens, a non-numeric last label. A non-default port is kept; the Jellyfin base path is appended.

If none applies: `409 no_public_url` on create, and Info says `enabled:false`. **The plugin does not resolve DNS** in the request path (slow, spoofable by split-horizon DNS, an availability risk): the host rules only reject names that cannot be public. A host that passes can still be unreachable from the internet; that is the admin's setup. An admin with an unusual name sets the Public URL explicitly (that setting skips the DNS-name rules but must be https).

**Switch and admin.** The §7 sharing on/off switch governs both modes. `GET /StatocystRelay/Shares/All` lists both kinds with `mode` (`relay` entries carry `deviceId`/`deviceName`, `direct` entries carry `userId`); `DELETE /StatocystRelay/Shares/All/{id}` revokes either.

**Security notes.** Public exposure is whatever Jellyfin is exposed to, plus `/StatocystShare/*`, which serves one track per valid token and nothing else. The sender must hold a valid Jellyfin token and have access to the item at creation time (the same check as relay mode).

## 9. OT pairing mode (account sign-in, no code)

Same TLS 1.3 session and ALPN (`statocyst-pair/1`) as section 1; the same u32 big-endian length-prefixed frames.
The first frame's first byte selects the mode:

- `0x01`: CPace message 1 (exactly 65 bytes). Unchanged; old clients keep working.
- `0x10`: OT request. A plugin without OT support answers `04|03` (protocol error) and closes, which is how a new app detects it and falls back to CPace.

Request (max 16 KiB): `10 | JSON {"assertion":"<JWT>","name":"1..64 chars","csr":"<base64 DER PKCS#10>"}`.
Reply: `06|JSON` (identical to the CPace success: `pluginSpkiSha256`, `deviceCaCert`, certificate) or `07|JSON {"code","message"}`.

Assertion: EdDSA (Ed25519) JWT signed by OT. Header `typ` is `statocyst-pair+jwt`, `kid` selects the key from the linked JWKS. Claims:
`iss` (the linked issuer), `aud` = `statocyst-pair`, `sub` (must equal the plugin's linked `ot_sub`), `connector_id` (must equal this plugin's own tunnel id, i.e. the first label of its tunnel host),
`cnf` = `{"tls-exporter": b64url(32 bytes)}`, `iat`, `exp` (60 s leeway), `jti`.

Channel binding: RFC 9266 `tls-exporter`, i.e. the TLS exporter with label `EXPORTER-Channel-Binding`, empty context, 32 bytes, from this very session (the same value CPace uses).
It is compared in constant time with `cnf.tls-exporter`. A relay that terminates or proxies TLS has a different exporter, so a relayed assertion cannot be replayed to the plugin.

Verification order: linked? (else `ot_not_linked`), rate limit (`ot_rate_limited`), signature and header (alg must be EdDSA, never `none`/HS*), typ, iss, aud, times, sub, connector_id, exporter, then `jti` replay.
Every verification failure returns the same code `ot_assertion_invalid`. The `jti` is spent as soon as verification succeeds, even if enrolment then fails (for example `csr_invalid`), so the app must mint a fresh assertion to retry.
Other codes: `bad_request` (malformed request JSON), `csr_invalid`, `csr_key_unsupported`. There is no `csr_key_mismatch`: in OT mode the CSR key is not bound to the assertion, the account owner's authorization is the trust root.

Keys: the JWKS (`ot_jwks_url`, recorded at link time) is fetched over HTTPS and cached 5 min; an unknown `kid` triggers a refetch at most once per minute per URL; stale keys are used if a refetch fails. Max 16 keys, 64 KB.
`jti` cache: kept until `exp` + leeway, at most 4096 entries; when full the plugin fails closed.

Rate limiting (shared with CPace): at most 10 assertion attempts per minute; 5 consecutive failures start the same exponential cooldown CPace uses (30 s doubling, cap 1 h), during which both modes refuse. Success resets the streak. OT mode needs no "arming" of a pairing code.

Account sign-in (admin config page, plugin calls OT directly): device authorization at `<oauth base>/device/code` and `/token` with `client_id=statocyst`; the access token (`aud=statocyst`, `typ=JWT`) is verified against the JWKS, then relay `POST /v1/connectors/claim` links the connector, then `ot_sub`, `ot_issuer`, `ot_jwks_url` and the email are stored.
