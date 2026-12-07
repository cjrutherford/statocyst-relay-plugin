using System.Net;
using System.Text;
using System.Text.Json;
using Jellyfin.Plugin.StatocystRelay.Devices;
using Jellyfin.Plugin.StatocystRelay.Http;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.StatocystRelay.Sharing;

/// <summary>
/// The plugin's own HTTP surface on the mTLS endpoint. It decides, per request, what an anonymous caller (no valid device
/// certificate) may do: only <c>/s/*</c>, served here and never forwarded. Device callers additionally get the sender API
/// (<c>/StatocystRelay/Shares</c>); everything else is forwarded to Jellyfin as before.
/// </summary>
internal sealed class ShareHandler : IRequestInterceptor
{
    private const int MaxBody = 8192;
    private const string CookiePrefix = "sc_";
    private const string Csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; media-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

    private readonly ShareStore _store;
    private readonly IShareMedia _media;
    private readonly IShareAuthorizer _auth;
    private readonly ILogger _log;
    private readonly Func<bool> _allowed;
    private readonly Func<string?> _publicHost;
    private readonly string _basePath;
    private readonly string _prefix;
    private readonly string _mode;
    private readonly Func<DateTimeOffset> _clock;
    private readonly RateLimiter _badTokens = new(30, TimeSpan.FromMinutes(1));

    /// <summary>Initializes a new instance of the <see cref="ShareHandler"/> class.</summary>
    /// <param name="store">Share store.</param>
    /// <param name="media">Audio and art source.</param>
    /// <param name="auth">Jellyfin access check.</param>
    /// <param name="allowed">Whether sharing is switched on.</param>
    /// <param name="publicHost">The tunnel hostname (null when unknown).</param>
    /// <param name="basePath">Jellyfin's base path ("" or "/jellyfin").</param>
    /// <param name="log">Logger.</param>
    /// <param name="clock">Clock.</param>
    /// <param name="prefix">Recipient route prefix: <c>/s</c> on the relay endpoint, <c>/StatocystShare</c> in direct mode.</param>
    /// <param name="mode">Which shares this handler serves: <see cref="ShareModes.Relay"/> or <see cref="ShareModes.Direct"/>.</param>
    public ShareHandler(ShareStore store, IShareMedia media, IShareAuthorizer auth, Func<bool> allowed, Func<string?> publicHost, string basePath, ILogger log, Func<DateTimeOffset>? clock = null, string prefix = "/s", string mode = ShareModes.Relay)
    {
        _prefix = prefix;
        _mode = mode;
        _store = store;
        _media = media;
        _auth = auth;
        _allowed = allowed;
        _publicHost = publicHost;
        _basePath = basePath.TrimEnd('/');
        _log = log;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    /// <summary>The path gate: which paths an anonymous connection may reach at all.</summary>
    /// <param name="path">Request path without query.</param>
    /// <returns>True for <c>/s</c> and anything under <c>/s/</c>.</returns>
    public static bool IsSharePath(string path) => path == "/s" || path.StartsWith("/s/", StringComparison.Ordinal);

    /// <inheritdoc />
    public async Task<InterceptResult> HandleAsync(RequestContext rc, HttpHead req, BufferedIo cio, Stream client, CancellationToken ct)
    {
        var target = req.Target;
        int q = target.IndexOfAny(new[] { '?', '#' });
        var path = q < 0 ? target : target[..q];

        if (IsSharePath(path))
        {
            var body = await ReadBodyAsync(req, cio, client, ct).ConfigureAwait(false);
            if (body is null)
            {
                return InterceptResult.Close;
            }

            return await HandleShareAsync(rc, req, path, client, ct).ConfigureAwait(false);
        }

        if (rc.Device is null)
        {
            return InterceptResult.Close; // anonymous connections get nothing but /s/*, exactly like a missing certificate before
        }

        var api = _basePath.Length > 0 && path.StartsWith(_basePath + "/", StringComparison.Ordinal) ? path[_basePath.Length..] : path;
        if (api == "/StatocystRelay/Shares" || IsDeviceShareId(api))
        {
            var body = await ReadBodyAsync(req, cio, client, ct).ConfigureAwait(false);
            if (body is null)
            {
                return InterceptResult.Close;
            }

            return await HandleSenderAsync(rc.Device, req, api, body, client, ct).ConfigureAwait(false);
        }

        return InterceptResult.Forward;
    }

    private static bool IsDeviceShareId(string api)
    {
        const string p = "/StatocystRelay/Shares/";
        return api.StartsWith(p, StringComparison.Ordinal) && api.Length == p.Length + 32 && api[p.Length..].All(Uri.IsHexDigit);
    }

    // ---- /s/* (anonymous allowed)

    /// <summary>Serves one recipient request (<c>{prefix}/...</c>). Direct mode calls this from the ASP.NET route.</summary>
    /// <param name="rc">Client address and path base.</param>
    /// <param name="req">The request head.</param>
    /// <param name="path">Request path below the path base, no query.</param>
    /// <param name="client">Raw HTTP/1.1 response sink.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>What to do with the connection.</returns>
    internal async Task<InterceptResult> HandleShareAsync(RequestContext rc, HttpHead req, string path, Stream client, CancellationToken ct)
    {
        if (!_allowed())
        {
            return await Text(client, req, 404, "Not Found", "Not found", ct).ConfigureAwait(false);
        }

        bool head = req.Method == "HEAD";
        if (path == _prefix + "/_/player.js" || path == _prefix + "/_/player.css")
        {
            if (req.Method is not ("GET" or "HEAD"))
            {
                return await Text(client, req, 405, "Method Not Allowed", "Method not allowed", ct).ConfigureAwait(false);
            }

            bool js = path.EndsWith(".js", StringComparison.Ordinal);
            var bytes = Asset(js ? "player.js" : "player.css");
            return await Send(client, req, 200, "OK", js ? "text/javascript; charset=utf-8" : "text/css; charset=utf-8", bytes, ct, cache: "no-cache").ConfigureAwait(false);
        }

        if (!path.StartsWith(_prefix + "/", StringComparison.Ordinal))
        {
            return await Gone(rc, client, req, ct).ConfigureAwait(false);
        }

        var parts = path[(_prefix.Length + 1)..].Split('/'); // token, [action]
        if (parts.Length is < 1 or > 2 || !ShareStore.IsWellFormedToken(parts[0]))
        {
            return await Gone(rc, client, req, ct).ConfigureAwait(false);
        }

        var token = parts[0];
        var action = parts.Length == 2 ? parts[1] : string.Empty;
        if (_badTokens.IsLimited(rc.ClientIp))
        {
            return await Text(client, req, 429, "Too Many Requests", "Too many attempts", ct, extra: new() { ["Retry-After"] = "60" }).ConfigureAwait(false);
        }

        var share = _store.FindByToken(token);
        if (share is null || share.Mode != _mode)
        {
            _badTokens.TryHit(rc.ClientIp);
            return await Gone(rc, client, req, ct).ConfigureAwait(false);
        }

        var now = _clock();
        bool session = _store.SessionValid(share.Id, CookieValue(req, CookiePrefix + share.Id));
        bool unconsumed = share.ConsumedAt is null && share.ExpiresAt > now;

        switch (action)
        {
            case "":
                if (req.Method is not ("GET" or "HEAD"))
                {
                    return await Text(client, req, 405, "Method Not Allowed", "Method not allowed", ct).ConfigureAwait(false);
                }

                if (session)
                {
                    return await Page(rc, client, req, "player", share, token, ct).ConfigureAwait(false);
                }

                return unconsumed ? await Page(rc, client, req, "tap", share, token, ct).ConfigureAwait(false) : await Gone(rc, client, req, ct).ConfigureAwait(false);

            case "play":
                if (req.Method != "POST")
                {
                    return await Text(client, req, 405, "Method Not Allowed", "Method not allowed", ct).ConfigureAwait(false);
                }

                if (!SameOrigin(req))
                {
                    return await Text(client, req, 403, "Forbidden", "Cross-origin request refused", ct).ConfigureAwait(false);
                }

                if (session)
                {
                    return await Send(client, req, 204, "No Content", null, null, ct, extra: new() { ["X-Statocyst-Open"] = OpenUrl(share.ItemId, req) }).ConfigureAwait(false); // already playing: idempotent
                }

                var consumed = _store.TryConsume(token);
                if (consumed is null)
                {
                    _badTokens.TryHit(rc.ClientIp);
                    return await Gone(rc, client, req, ct).ConfigureAwait(false);
                }

                var cookie = _store.StartSession(consumed.Id);
                _media.Prefetch(consumed.ItemId);
                var max = (int)ShareLimits.SessionLifetime.TotalSeconds;
                return await Send(client, req, 204, "No Content", null, null, ct, extra: new() { ["Set-Cookie"] = $"{CookiePrefix}{consumed.Id}={cookie}; Path={rc.PathBase}{_prefix}/; Max-Age={max}; HttpOnly; Secure; SameSite=Strict", ["X-Statocyst-Open"] = OpenUrl(consumed.ItemId, req) }).ConfigureAwait(false);

            case "stream":
                if (req.Method is not ("GET" or "HEAD"))
                {
                    return await Text(client, req, 405, "Method Not Allowed", "Method not allowed", ct).ConfigureAwait(false);
                }

                if (!session)
                {
                    _badTokens.TryHit(rc.ClientIp);
                    return await Gone(rc, client, req, ct).ConfigureAwait(false);
                }

                return await StreamAsync(client, req, share.ItemId, head, ct).ConfigureAwait(false);

            case "status":
                if (req.Method is not ("GET" or "HEAD"))
                {
                    return await Text(client, req, 405, "Method Not Allowed", "Method not allowed", ct).ConfigureAwait(false);
                }

                if (!session)
                {
                    return await Gone(rc, client, req, ct).ConfigureAwait(false);
                }

                // seekable: the complete cache file exists, so Range requests work (until then the stream is live-only)
                return await Json(client, req, 200, "OK", new { seekable = _media.IsCached(share.ItemId) }, ct).ConfigureAwait(false);

            case "art":
                if (req.Method is not ("GET" or "HEAD"))
                {
                    return await Text(client, req, 405, "Method Not Allowed", "Method not allowed", ct).ConfigureAwait(false);
                }

                if (!session && !unconsumed)
                {
                    return await Gone(rc, client, req, ct).ConfigureAwait(false);
                }

                var art = await _media.GetArtAsync(share.ItemId, ct).ConfigureAwait(false);
                return art is null
                    ? await Text(client, req, 404, "Not Found", "No cover art", ct).ConfigureAwait(false)
                    : await Send(client, req, 200, "OK", "image/jpeg", art, ct, cache: "private, max-age=3600").ConfigureAwait(false);

            default:
                return await Gone(rc, client, req, ct).ConfigureAwait(false);
        }
    }

    private async Task<InterceptResult> StreamAsync(Stream client, HttpHead req, string itemId, bool head, CancellationToken ct)
    {
        using var audio = await _media.OpenAudioAsync(itemId, ct).ConfigureAwait(false);
        if (audio is null || !File.Exists(audio.Path))
        {
            return await Text(client, req, 404, "Not Found", "Audio unavailable", ct).ConfigureAwait(false);
        }

        FileStream fs;
        try
        {
            fs = new FileStream(audio.Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 64 * 1024, useAsync: true);
        }
        catch (FileNotFoundException)
        {
            // the transcode finished between the check and the open: the cache file is there now
            using var again = await _media.OpenAudioAsync(itemId, ct).ConfigureAwait(false);
            return again is null || again.Completion is not null ? await Text(client, req, 404, "Not Found", "Audio unavailable", ct).ConfigureAwait(false) : await ServeFileAsync(client, req, again.Path, head, ct).ConfigureAwait(false);
        }

        await using (fs)
        {
            if (audio.Completion is { } writing)
            {
                return await ServeLiveAsync(client, fs, writing, head, ct).ConfigureAwait(false);
            }
        }

        return await ServeFileAsync(client, req, audio.Path, head, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// The transcode is still running: stream the fragmented file as it grows. No Content-Length and no ranges (the size is unknown), so
    /// even a Range probe such as Safari's <c>bytes=0-1</c> gets a 200 that starts playing at once; the connection closes at the end.
    /// </summary>
    private static async Task<InterceptResult> ServeLiveAsync(Stream client, FileStream fs, Task<bool> writing, bool head, CancellationToken ct)
    {
        var h = new List<KeyValuePair<string, string>>
        {
            new("Content-Type", "audio/mp4"),
            new("Accept-Ranges", "none"),
            new("Cache-Control", "private, no-store"),
            new("Content-Disposition", "inline"),
        };
        AddSecurityHeaders(h);
        await client.WriteAsync(Head(200, "OK", h, close: true), ct).ConfigureAwait(false);
        if (!head)
        {
            await GrowingFile.TailAsync(fs, writing, client, TimeSpan.FromMilliseconds(100), ct).ConfigureAwait(false);
        }

        await client.FlushAsync(ct).ConfigureAwait(false);
        return InterceptResult.Close;
    }

    private async Task<InterceptResult> ServeFileAsync(Stream client, HttpHead req, string file, bool head, CancellationToken ct)
    {
        await using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 64 * 1024, useAsync: true);
        long len = fs.Length;
        var range = ParseRange(req.Get("Range"), len, out bool unsatisfiable);
        var h = new List<KeyValuePair<string, string>>();
        int status = 200;
        string reason = "OK";
        long start = 0, count = len;
        if (unsatisfiable)
        {
            return await Send(client, req, 416, "Range Not Satisfiable", null, null, ct, extra: new() { ["Content-Range"] = $"bytes */{len}" }).ConfigureAwait(false);
        }

        if (range is { } r)
        {
            status = 206;
            reason = "Partial Content";
            start = r.Start;
            count = r.End - r.Start + 1;
            h.Add(new("Content-Range", $"bytes {r.Start}-{r.End}/{len}"));
        }

        h.Add(new("Content-Type", "audio/mp4"));
        h.Add(new("Accept-Ranges", "bytes"));
        h.Add(new("Content-Length", count.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        h.Add(new("Cache-Control", "private, no-store"));
        h.Add(new("Content-Disposition", "inline"));
        AddSecurityHeaders(h);
        await client.WriteAsync(Head(status, reason, h, close: false), ct).ConfigureAwait(false);
        if (!head)
        {
            fs.Position = start;
            var buf = new byte[64 * 1024];
            long left = count;
            while (left > 0)
            {
                int n = await fs.ReadAsync(buf.AsMemory(0, (int)Math.Min(buf.Length, left)), ct).ConfigureAwait(false);
                if (n == 0)
                {
                    return InterceptResult.Close;
                }

                await client.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
                left -= n;
            }
        }

        await client.FlushAsync(ct).ConfigureAwait(false);
        return InterceptResult.KeepAlive;
    }

    /// <summary>Builds the deep link that opens the track in the Statocyst app: <c>statocyst://track/{itemId}?host={relayHost}</c>.</summary>
    private string OpenUrl(string itemId, HttpHead req)
    {
        var host = _publicHost() ?? NormalizeHost(req.Get("Host")) ?? string.Empty;
        return OpenLink(itemId, PublicHost.Split(host).Host.ToLowerInvariant()); // the app's deep link carries a bare hostname (no port)
    }

    /// <summary>Formats the deep link.</summary>
    /// <param name="itemId">Jellyfin item id (32 hex).</param>
    /// <param name="host">The relay's public tunnel hostname.</param>
    /// <returns>The link.</returns>
    internal static string OpenLink(string itemId, string host) => $"statocyst://track/{itemId}?host={Uri.EscapeDataString(host)}";

    /// <summary>Parses a single byte range. Multiple ranges are ignored (full response).</summary>
    /// <param name="header">Range header value.</param>
    /// <param name="len">Resource length.</param>
    /// <param name="unsatisfiable">Set when the range cannot be served (416).</param>
    /// <returns>Inclusive range, or null for the whole resource.</returns>
    internal static (long Start, long End)? ParseRange(string? header, long len, out bool unsatisfiable)
    {
        unsatisfiable = false;
        if (header is null || !header.StartsWith("bytes=", StringComparison.OrdinalIgnoreCase) || header.Contains(','))
        {
            return null;
        }

        var spec = header[6..].Trim();
        int dash = spec.IndexOf('-');
        if (dash < 0)
        {
            return null;
        }

        var a = spec[..dash];
        var b = spec[(dash + 1)..];
        long start, end;
        if (a.Length == 0)
        {
            if (!long.TryParse(b, System.Globalization.NumberStyles.None, null, out var suffix) || suffix == 0)
            {
                unsatisfiable = suffix == 0 && b.Length > 0;
                return null;
            }

            start = Math.Max(0, len - suffix);
            end = len - 1;
        }
        else
        {
            if (!long.TryParse(a, System.Globalization.NumberStyles.None, null, out start))
            {
                return null;
            }

            if (b.Length == 0)
            {
                end = len - 1;
            }
            else if (!long.TryParse(b, System.Globalization.NumberStyles.None, null, out end))
            {
                return null;
            }

            end = Math.Min(end, len - 1);
        }

        if (start >= len || start > end)
        {
            unsatisfiable = true;
            return null;
        }

        return (start, end);
    }

    // ---- sender API (device certificate required)

    private async Task<InterceptResult> HandleSenderAsync(DeviceRecord device, HttpHead req, string api, byte[] body, Stream client, CancellationToken ct)
    {
        if (!_allowed())
        {
            return await Json(client, req, 403, "Forbidden", new { error = "sharing_disabled", message = "Song sharing is turned off on this server." }, ct).ConfigureAwait(false);
        }

        const string prefix = "/StatocystRelay/Shares/";
        if (api == "/StatocystRelay/Shares")
        {
            if (req.Method == "GET")
            {
                var now = _clock();
                var owner = await SenderUserAsync(device, req, ct).ConfigureAwait(false);
                var list = _store.ListOwned(device.Id, owner).Select(s => new
                {
                    id = s.Id,
                    itemId = s.ItemId,
                    title = s.Title,
                    artist = s.Artist,
                    createdAt = s.CreatedAt,
                    expiresAt = s.ExpiresAt,
                    consumedAt = s.ConsumedAt,
                    status = s.ConsumedAt is not null ? "played" : s.ExpiresAt <= now ? "expired" : "active",
                });
                return await Json(client, req, 200, "OK", list, ct).ConfigureAwait(false);
            }

            if (req.Method == "POST")
            {
                return await CreateAsync(device, req, body, client, ct).ConfigureAwait(false);
            }

            return await Json(client, req, 405, "Method Not Allowed", new { error = "method_not_allowed" }, ct).ConfigureAwait(false);
        }

        if (req.Method == "DELETE" && api.StartsWith(prefix, StringComparison.Ordinal))
        {
            var id = api[prefix.Length..].ToLowerInvariant();
            var owner = await SenderUserAsync(device, req, ct).ConfigureAwait(false);
            return _store.RevokeOwned(id, device.Id, owner)
                ? await Send(client, req, 204, "No Content", null, null, ct).ConfigureAwait(false)
                : await Json(client, req, 404, "Not Found", new { error = "not_found" }, ct).ConfigureAwait(false);
        }

        return await Json(client, req, 405, "Method Not Allowed", new { error = "method_not_allowed" }, ct).ConfigureAwait(false);
    }

    private async Task<InterceptResult> CreateAsync(DeviceRecord device, HttpHead req, byte[] body, Stream client, CancellationToken ct)
    {
        var token = JellyfinToken(req);
        if (token is null)
        {
            return await Json(client, req, 401, "Unauthorized", new { error = "missing_token", message = "Send the Jellyfin token in X-Emby-Token." }, ct).ConfigureAwait(false);
        }

        string? itemRaw = null;
        int hours = ShareLimits.DefaultHours;
        try
        {
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            itemRaw = root.TryGetProperty("itemId", out var i) && i.ValueKind == JsonValueKind.String ? i.GetString() : null;
            if (root.TryGetProperty("expiresInHours", out var h))
            {
                if (h.ValueKind != JsonValueKind.Number || !h.TryGetInt32(out hours))
                {
                    itemRaw = null;
                }
            }
        }
        catch (JsonException)
        {
            itemRaw = null;
        }

        if (itemRaw is null || !Guid.TryParse(itemRaw, out var guid) || hours < 1 || hours > ShareLimits.MaxHours)
        {
            return await Json(client, req, 400, "Bad Request", new { error = "bad_request", message = $"Body: {{\"itemId\":\"<audio item id>\",\"expiresInHours\":1..{ShareLimits.MaxHours}}}." }, ct).ConfigureAwait(false);
        }

        var itemId = guid.ToString("N");
        var now = _clock();
        if (_store.CountCreatedSince(device.Id, now - ShareLimits.CreateWindow) >= ShareLimits.CreatesPerWindow)
        {
            return await Json(client, req, 429, "Too Many Requests", new { error = "rate_limited", message = "Too many share links from this device. Try again later." }, ct, extra: new() { ["Retry-After"] = "600" }).ConfigureAwait(false);
        }

        ShareAuthResult? who;
        try
        {
            who = await _auth.AuthorizeAsync(token, itemId, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            _log.LogWarning("share authorization failed: {Msg}", ex.Message);
            return await Json(client, req, 502, "Bad Gateway", new { error = "jellyfin_unavailable" }, ct).ConfigureAwait(false);
        }

        if (who is null)
        {
            return await Json(client, req, 403, "Forbidden", new { error = "forbidden", message = "The token is invalid or this user cannot share that track." }, ct).ConfigureAwait(false);
        }

        var (rec, secret) = _store.Create(itemId, device.Id, who.UserId, who.Title, who.Artist, TimeSpan.FromHours(hours));
        var host = _publicHost() ?? NormalizeHost(req.Get("Host")) ?? string.Empty;
        _log.LogInformation("share {Id} created by device {Device}", rec.Id, device.Id);
        return await Json(client, req, 201, "Created", new { id = rec.Id, url = $"https://{host}/s/{secret}", expiresAt = rec.ExpiresAt }, ct).ConfigureAwait(false);
    }

    /// <summary>Resolves the Jellyfin user behind the request token (null when absent or invalid) and backfills legacy ownerless shares of this device.</summary>
    private async Task<string?> SenderUserAsync(DeviceRecord device, HttpHead req, CancellationToken ct)
    {
        var token = JellyfinToken(req);
        if (token is null)
        {
            return null;
        }

        string? user;
        try
        {
            user = await _auth.GetUserIdAsync(token, ct).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            _log.LogWarning(e, "share owner lookup failed");
            return null;
        }

        if (!string.IsNullOrEmpty(user))
        {
            _store.BackfillOwner(device.Id, user);
            return user;
        }

        return null;
    }

    private static string? JellyfinToken(HttpHead req)
    {
        var t = req.Get("X-Emby-Token") ?? req.Get("X-MediaBrowser-Token");
        if (!string.IsNullOrWhiteSpace(t))
        {
            return t.Trim();
        }

        var a = req.Get("Authorization") ?? req.Get("X-Emby-Authorization");
        if (a is not null)
        {
            int i = a.IndexOf("Token=\"", StringComparison.OrdinalIgnoreCase);
            if (i >= 0)
            {
                int s = i + 7;
                int e = a.IndexOf('"', s);
                if (e > s)
                {
                    return a[s..e];
                }
            }
        }

        return null;
    }

    // ---- CSRF, cookies, hosts

    private bool SameOrigin(HttpHead req)
    {
        var host = NormalizeHost(req.Get("Host"));
        if (host is null)
        {
            return false;
        }

        var pub = NormalizeHost(_publicHost());
        bool direct = _mode == ShareModes.Direct;
        if (!direct && pub is not null && !host.Equals(pub, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (req.Get("X-Statocyst-Share") != "1")
        {
            return false;
        }

        var origin = req.Get("Origin");
        if (origin is not null)
        {
            // direct mode: a reverse proxy may rewrite Host, so the configured public host is accepted as well
            return origin.Equals("https://" + host, StringComparison.OrdinalIgnoreCase)
                   || (direct && pub is not null && origin.Equals("https://" + pub, StringComparison.OrdinalIgnoreCase));
        }

        return string.Equals(req.Get("Sec-Fetch-Site"), "same-origin", StringComparison.OrdinalIgnoreCase);
    }

    private static string? NormalizeHost(string? h)
    {
        if (string.IsNullOrWhiteSpace(h))
        {
            return null;
        }

        h = h.Trim();
        return h.EndsWith(":443", StringComparison.Ordinal) ? h[..^4] : h;
    }

    internal static string? CookieValue(HttpHead req, string name)
    {
        var c = req.Get("Cookie");
        if (c is null)
        {
            return null;
        }

        foreach (var part in c.Split(';'))
        {
            var kv = part.Trim();
            int eq = kv.IndexOf('=');
            if (eq > 0 && kv[..eq] == name)
            {
                return kv[(eq + 1)..];
            }
        }

        return null;
    }

    // ---- responses

    private static byte[] Asset(string name)
    {
        using var s = typeof(ShareHandler).Assembly.GetManifestResourceStream("Jellyfin.Plugin.StatocystRelay.Sharing.Assets." + name)
                      ?? throw new InvalidOperationException("missing resource " + name);
        using var ms = new MemoryStream();
        s.CopyTo(ms);
        return ms.ToArray();
    }

    private async Task<InterceptResult> Page(RequestContext rc, Stream client, HttpHead req, string mode, ShareRecord share, string token, CancellationToken ct)
    {
        var host = _publicHost() ?? NormalizeHost(req.Get("Host")) ?? string.Empty;
        var ext = rc.PathBase + _prefix;
        var baseUrl = ext + "/" + token;
        var title = WebUtility.HtmlEncode(share.Title);
        var artist = WebUtility.HtmlEncode(share.Artist ?? string.Empty);
        var og = mode == "tap"
            ? $"<meta property=\"og:type\" content=\"music.song\">\n<meta property=\"og:title\" content=\"{title}\">\n<meta property=\"og:description\" content=\"{(artist.Length > 0 ? artist + " - " : string.Empty)}Shared with Statocyst\">\n<meta property=\"og:image\" content=\"https://{WebUtility.HtmlEncode(host)}{baseUrl}/art\">\n<meta name=\"twitter:card\" content=\"summary\">"
            : string.Empty;
        // The item id is only handed to someone whose session already consumed the share (player mode); the tap page and its
        // OpenGraph preview never carry it. Navigation to a custom scheme is not governed by the CSP fetch directives.
        var open = mode == "player" ? WebUtility.HtmlEncode(OpenLink(share.ItemId, host)) : string.Empty;
        var html = Encoding.UTF8.GetString(Asset("player.html"))
            .Replace("{{OG}}", og, StringComparison.Ordinal)
            .Replace("{{ASSETS}}", ext + "/_", StringComparison.Ordinal)
            .Replace("{{MODE}}", mode, StringComparison.Ordinal)
            .Replace("{{BASE}}", baseUrl, StringComparison.Ordinal)
            .Replace("{{TITLE}}", title, StringComparison.Ordinal)
            .Replace("{{ARTIST}}", artist, StringComparison.Ordinal)
            .Replace("{{MESSAGE}}", string.Empty, StringComparison.Ordinal)
            .Replace("{{BUTTON}}", mode == "tap" ? "Tap to play" : "Play", StringComparison.Ordinal)
            .Replace("{{GET_URL}}", ShareLimits.GetStatocystUrl, StringComparison.Ordinal)
            .Replace("{{OPEN_URL}}", open, StringComparison.Ordinal)
            .Replace("{{OPEN_HIDDEN}}", open.Length == 0 ? " hidden" : string.Empty, StringComparison.Ordinal);
        return await Send(client, req, 200, "OK", "text/html; charset=utf-8", Encoding.UTF8.GetBytes(html), ct).ConfigureAwait(false);
    }

    private async Task<InterceptResult> Gone(RequestContext rc, Stream client, HttpHead req, CancellationToken ct)
    {
        var html = Encoding.UTF8.GetString(Asset("player.html"))
            .Replace("{{OG}}", string.Empty, StringComparison.Ordinal)
            .Replace("{{ASSETS}}", rc.PathBase + _prefix + "/_", StringComparison.Ordinal)
            .Replace("{{MODE}}", "gone", StringComparison.Ordinal)
            .Replace("{{BASE}}", rc.PathBase + _prefix + "/_", StringComparison.Ordinal)
            .Replace("{{TITLE}}", "Link unavailable", StringComparison.Ordinal)
            .Replace("{{ARTIST}}", string.Empty, StringComparison.Ordinal)
            .Replace("{{MESSAGE}}", "This link has been used or has expired.", StringComparison.Ordinal)
            .Replace("{{BUTTON}}", "Play", StringComparison.Ordinal)
            .Replace("{{GET_URL}}", ShareLimits.GetStatocystUrl, StringComparison.Ordinal)
            .Replace("{{OPEN_URL}}", string.Empty, StringComparison.Ordinal)
            .Replace("{{OPEN_HIDDEN}}", " hidden", StringComparison.Ordinal);
        return await Send(client, req, 404, "Not Found", "text/html; charset=utf-8", Encoding.UTF8.GetBytes(html), ct).ConfigureAwait(false);
    }

    private static Task<InterceptResult> Text(Stream client, HttpHead req, int status, string reason, string text, CancellationToken ct, Dictionary<string, string>? extra = null) =>
        Send(client, req, status, reason, "text/plain; charset=utf-8", Encoding.UTF8.GetBytes(text), ct, extra: extra);

    private static Task<InterceptResult> Json(Stream client, HttpHead req, int status, string reason, object value, CancellationToken ct, Dictionary<string, string>? extra = null) =>
        Send(client, req, status, reason, "application/json; charset=utf-8", JsonSerializer.SerializeToUtf8Bytes(value), ct, extra: extra);

    private static async Task<InterceptResult> Send(Stream client, HttpHead req, int status, string reason, string? contentType, byte[]? body, CancellationToken ct, string cache = "no-store", Dictionary<string, string>? extra = null)
    {
        var h = new List<KeyValuePair<string, string>>();
        if (contentType is not null)
        {
            h.Add(new("Content-Type", contentType));
        }

        h.Add(new("Content-Length", (body?.Length ?? 0).ToString(System.Globalization.CultureInfo.InvariantCulture)));
        h.Add(new("Cache-Control", cache));
        AddSecurityHeaders(h);
        if (extra is not null)
        {
            foreach (var kv in extra)
            {
                h.Add(new(kv.Key, kv.Value));
            }
        }

        await client.WriteAsync(Head(status, reason, h, close: false), ct).ConfigureAwait(false);
        if (body is { Length: > 0 } && req.Method != "HEAD")
        {
            await client.WriteAsync(body, ct).ConfigureAwait(false);
        }

        await client.FlushAsync(ct).ConfigureAwait(false);
        return InterceptResult.KeepAlive;
    }

    private static void AddSecurityHeaders(List<KeyValuePair<string, string>> h)
    {
        h.Add(new("Content-Security-Policy", Csp));
        h.Add(new("X-Content-Type-Options", "nosniff"));
        h.Add(new("Referrer-Policy", "no-referrer"));
        h.Add(new("X-Frame-Options", "DENY"));
        h.Add(new("Cross-Origin-Resource-Policy", "same-origin"));
        h.Add(new("X-Robots-Tag", "noindex, nofollow"));
    }

    private static byte[] Head(int status, string reason, List<KeyValuePair<string, string>> headers, bool close)
    {
        var sb = new StringBuilder();
        sb.Append("HTTP/1.1 ").Append(status).Append(' ').Append(reason).Append("\r\n");
        foreach (var kv in headers)
        {
            sb.Append(kv.Key).Append(": ").Append(kv.Value).Append("\r\n");
        }

        if (close)
        {
            sb.Append("Connection: close\r\n");
        }

        sb.Append("\r\n");
        return Encoding.Latin1.GetBytes(sb.ToString());
    }

    /// <summary>Reads a small request body. Returns null after answering (and the caller closes) when it is too big or chunked.</summary>
    private static async Task<byte[]?> ReadBodyAsync(HttpHead req, BufferedIo cio, Stream client, CancellationToken ct)
    {
        long? len;
        try
        {
            len = req.ContentLength();
        }
        catch (RelayHttpException)
        {
            await Fail(client, 400, "Bad Request", ct).ConfigureAwait(false);
            return null;
        }

        if (req.IsChunked())
        {
            await Fail(client, 411, "Length Required", ct).ConfigureAwait(false);
            return null;
        }

        if (len is null or 0)
        {
            return Array.Empty<byte>();
        }

        if (len > MaxBody)
        {
            await Fail(client, 413, "Content Too Large", ct).ConfigureAwait(false);
            return null;
        }

        if ((req.Get("Expect") ?? string.Empty).Contains("100-continue", StringComparison.OrdinalIgnoreCase))
        {
            await client.WriteAsync("HTTP/1.1 100 Continue\r\n\r\n"u8.ToArray(), ct).ConfigureAwait(false);
        }

        using var ms = new MemoryStream();
        await cio.CopyExactAsync(ms, len.Value, ct).ConfigureAwait(false);
        return ms.ToArray();
    }

    private static async Task Fail(Stream client, int status, string reason, CancellationToken ct)
    {
        var h = new List<KeyValuePair<string, string>> { new("Content-Length", "0") };
        AddSecurityHeaders(h);
        await client.WriteAsync(Head(status, reason, h, close: true), ct).ConfigureAwait(false);
        await client.FlushAsync(ct).ConfigureAwait(false);
    }
}
