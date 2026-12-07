using System.Text;
using Jellyfin.Plugin.StatocystRelay.Devices;
using Jellyfin.Plugin.StatocystRelay.Http;
using Jellyfin.Plugin.StatocystRelay.Sharing;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Jellyfin.Plugin.StatocystRelay.Tests;

public class ShareStoreTests
{
    [Fact]
    public void Persists_only_the_hash_never_the_token()
    {
        var dir = Directory.CreateTempSubdirectory().FullName;
        var store = ShareStore.Open(dir);
        var (rec, token) = store.Create("a".PadLeft(32, '0'), "dev1", "u1", "Song", "Band", TimeSpan.FromDays(1));
        var json = File.ReadAllText(Path.Combine(dir, "shares.json"));
        Assert.DoesNotContain(token, json);
        Assert.Contains(ShareStore.Hash(token), json);
        Assert.Equal(43, token.Length);
        Assert.True(ShareStore.IsWellFormedToken(token));
        Assert.Equal(ShareStore.Hash(token), rec.TokenHash);

        var reopened = ShareStore.Open(dir);
        Assert.NotNull(reopened.FindByToken(token));
        Assert.Null(reopened.FindByToken(ShareStore.NewSecret()));
    }

    [Fact]
    public async Task Consume_succeeds_exactly_once_under_concurrency()
    {
        var store = ShareStore.Open(null);
        var (_, token) = store.Create("i", "d", "u", "t", null, TimeSpan.FromHours(1));
        var wins = 0;
        await Task.WhenAll(Enumerable.Range(0, 64).Select(_ => Task.Run(() =>
        {
            if (store.TryConsume(token) is not null)
            {
                Interlocked.Increment(ref wins);
            }
        })));
        Assert.Equal(1, wins);
        Assert.NotNull(store.FindByToken(token)!.ConsumedAt);
    }

    [Fact]
    public void Expired_and_revoked_tokens_cannot_be_consumed()
    {
        var now = DateTimeOffset.UtcNow;
        var store = ShareStore.Open(null, () => now);
        var (_, t1) = store.Create("i", "d", "u", "t", null, TimeSpan.FromHours(1));
        now += TimeSpan.FromHours(2);
        Assert.Null(store.TryConsume(t1));

        var (r2, t2) = store.Create("i", "d", "u", "t", null, TimeSpan.FromHours(1));
        Assert.True(store.Revoke(r2.Id, "d"));
        Assert.Null(store.TryConsume(t2));
        Assert.Null(store.FindByToken(t2));
    }

    [Fact]
    public void Only_the_creating_device_may_revoke()
    {
        var store = ShareStore.Open(null);
        var (r, _) = store.Create("i", "dev-a", "u", "t", null, TimeSpan.FromHours(1));
        Assert.False(store.Revoke(r.Id, "dev-b"));
        Assert.Empty(store.List("dev-b"));
        Assert.Single(store.List("dev-a"));
        Assert.True(store.Revoke(r.Id, null)); // admin
    }

    [Fact]
    public void Session_is_bound_to_one_share_and_dies_with_revocation_or_time()
    {
        var now = DateTimeOffset.UtcNow;
        var store = ShareStore.Open(null, () => now);
        var (a, ta) = store.Create("i1", "d", "u", "t", null, TimeSpan.FromDays(1));
        var (b, tb) = store.Create("i2", "d", "u", "t", null, TimeSpan.FromDays(1));
        store.TryConsume(ta);
        store.TryConsume(tb);
        var cookie = store.StartSession(a.Id);
        Assert.True(store.SessionValid(a.Id, cookie));
        Assert.False(store.SessionValid(b.Id, cookie), "a session must not open another share");
        Assert.False(store.SessionValid(a.Id, cookie + "x"));
        Assert.False(store.SessionValid(a.Id, null));

        now += ShareLimits.SessionLifetime + TimeSpan.FromSeconds(1);
        Assert.False(store.SessionValid(a.Id, cookie));

        now = DateTimeOffset.UtcNow;
        var c2 = store.StartSession(b.Id);
        Assert.True(store.SessionValid(b.Id, c2));
        store.Revoke(b.Id, "d");
        Assert.False(store.SessionValid(b.Id, c2));
    }

    [Fact]
    public void Creation_counts_per_device_in_a_window_and_prune_drops_old_records()
    {
        var now = DateTimeOffset.UtcNow;
        var store = ShareStore.Open(null, () => now);
        for (int i = 0; i < 3; i++)
        {
            store.Create("i", "dev", "u", "t", null, TimeSpan.FromHours(1));
        }

        store.Create("i", "other", "u", "t", null, TimeSpan.FromHours(1));
        Assert.Equal(3, store.CountCreatedSince("dev", now - ShareLimits.CreateWindow));
        now += TimeSpan.FromDays(3);
        Assert.Equal(0, store.CountCreatedSince("dev", now - ShareLimits.CreateWindow));
        Assert.Equal(4, store.Prune());
        Assert.Empty(store.List(null));
    }

    [Fact]
    public void Rate_limiter_blocks_after_max_and_recovers()
    {
        var now = DateTimeOffset.UtcNow;
        var rl = new RateLimiter(3, TimeSpan.FromMinutes(1), () => now);
        Assert.True(rl.TryHit("a"));
        Assert.True(rl.TryHit("a"));
        Assert.False(rl.IsLimited("a"));
        Assert.True(rl.TryHit("a"));
        Assert.True(rl.IsLimited("a"));
        Assert.False(rl.TryHit("a"));
        Assert.True(rl.TryHit("b"));
        now += TimeSpan.FromMinutes(2);
        Assert.True(rl.TryHit("a"));
    }

    [Theory]
    [InlineData("bytes=0-9", 100, 0, 9, false)]
    [InlineData("bytes=90-", 100, 90, 99, false)]
    [InlineData("bytes=-10", 100, 90, 99, false)]
    [InlineData("bytes=50-500", 100, 50, 99, false)]
    public void Range_parsing(string h, long len, long s, long e, bool bad)
    {
        var r = ShareHandler.ParseRange(h, len, out var unsat);
        Assert.Equal(bad, unsat);
        Assert.Equal((s, e), r!.Value);
    }

    [Theory]
    [InlineData("bytes=100-", 100)]
    [InlineData("bytes=9-3", 100)]
    public void Unsatisfiable_ranges(string h, long len)
    {
        Assert.Null(ShareHandler.ParseRange(h, len, out var unsat));
        Assert.True(unsat);
    }

    [Fact]
    public void Multi_range_and_garbage_serve_the_whole_file()
    {
        Assert.Null(ShareHandler.ParseRange("bytes=0-1,5-6", 100, out var u1));
        Assert.False(u1);
        Assert.Null(ShareHandler.ParseRange("items=0-1", 100, out var u2));
        Assert.False(u2);
    }
}

public class ShareHandlerTests
{
    private const string Host = "abc.tunnel.localtest";
    private static readonly string ItemId = Guid.NewGuid().ToString("N");

    private sealed class FakeMedia : IShareMedia
    {
        public string? File { get; set; }

        public int Prefetched { get; private set; }

        public void Prefetch(string itemId) => Prefetched++;

        public TaskCompletionSource<bool>? Writing { get; set; }

        public bool Cached { get; set; } = true;

        public bool IsCached(string itemId) => Cached;

        public Task<ShareAudio?> OpenAudioAsync(string itemId, CancellationToken ct) =>
            Task.FromResult<ShareAudio?>(File is null ? null : new ShareAudio(File, Writing?.Task));

        public Task<byte[]?> GetArtAsync(string itemId, CancellationToken ct) => Task.FromResult<byte[]?>(null);
    }

    private sealed class FakeAuth : IShareAuthorizer
    {
        public Task<ShareAuthResult?> AuthorizeAsync(string embyToken, string itemId, CancellationToken ct) =>
            Task.FromResult<ShareAuthResult?>(embyToken == "good" && itemId == ItemId ? new ShareAuthResult("user1", "Tone <b>", "The Band") : null);

        public Task<string?> GetUserIdAsync(string embyToken, CancellationToken ct) => Task.FromResult<string?>(embyToken == "good" ? "user1" : null);
    }

    private sealed class Rig
    {
        public ShareStore Store = ShareStore.Open(null);
        public FakeMedia Media = new();
        public bool Allowed = true;
        public ShareHandler H;
        public DeviceRecord Device = new() { Id = "dev1", Name = "phone" };

        public Rig() => H = new ShareHandler(Store, Media, new FakeAuth(), () => Allowed, () => Host, string.Empty, NullLogger.Instance);

        public async Task<(InterceptResult R, string Text, string Head)> Send(string method, string path, DeviceRecord? dev, string[]? headers = null, string? body = null)
        {
            var sb = new StringBuilder($"{method} {path} HTTP/1.1\r\nHost: {Host}\r\n");
            foreach (var h in headers ?? Array.Empty<string>())
            {
                sb.Append(h).Append("\r\n");
            }

            var bytes = body is null ? Array.Empty<byte>() : Encoding.UTF8.GetBytes(body);
            if (body is not null)
            {
                sb.Append("Content-Length: ").Append(bytes.Length).Append("\r\n");
            }

            sb.Append("\r\n");
            var req = HttpHeadParser.ParseRequest(Encoding.Latin1.GetBytes(sb.ToString()));
            var cio = new BufferedIo(new MemoryStream(bytes));
            var output = new MemoryStream();
            var r = await H.HandleAsync(new RequestContext("203.0.113.7", dev), req, cio, output, CancellationToken.None);
            var all = Encoding.UTF8.GetString(output.ToArray());
            int i = all.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            return (r, i < 0 ? string.Empty : all[(i + 4)..], i < 0 ? all : all[..i]);
        }

        public async Task<string> CreateToken()
        {
            var res = await Send("POST", "/StatocystRelay/Shares", Device, new[] { "X-Emby-Token: good" }, $"{{\"itemId\":\"{ItemId}\",\"expiresInHours\":24}}");
            Assert.Contains("201 Created", res.Head);
            var url = System.Text.Json.JsonDocument.Parse(res.Text).RootElement.GetProperty("url").GetString()!;
            Assert.StartsWith($"https://{Host}/s/", url);
            return url[(url.LastIndexOf('/') + 1)..];
        }
    }

    private static string[] Play(string extra = "") => new[] { $"Origin: https://{Host}", "X-Statocyst-Share: 1" };

    [Fact]
    public async Task Anonymous_connection_reaches_only_slash_s()
    {
        var rig = new Rig();
        foreach (var path in new[] { "/System/Info", "/Items", "/StatocystRelay/Shares", "/StatocystRelay/Devices", "/", "/sx/abc", "/S/abc" })
        {
            var r = await rig.Send("GET", path, null);
            Assert.Equal(InterceptResult.Close, r.R);
            Assert.Equal(string.Empty, r.Head);
        }

        var post = await rig.Send("POST", "/StatocystRelay/Shares", null, new[] { "X-Emby-Token: good" }, "{}");
        Assert.Equal(InterceptResult.Close, post.R);

        var s = await rig.Send("GET", "/s/nonsense", null);
        Assert.Equal(InterceptResult.KeepAlive, s.R);
        Assert.Contains("404", s.Head);
    }

    [Fact]
    public async Task Device_requests_outside_slash_s_are_forwarded()
    {
        var rig = new Rig();
        Assert.Equal(InterceptResult.Forward, (await rig.Send("GET", "/System/Info", rig.Device)).R);
        Assert.Equal(InterceptResult.Forward, (await rig.Send("GET", "/StatocystRelay/Shares/All", rig.Device)).R);
        Assert.Equal(InterceptResult.Forward, (await rig.Send("DELETE", "/StatocystRelay/Shares/All/abc", rig.Device)).R);
    }

    [Fact]
    public async Task Tap_page_does_not_consume_then_play_consumes_once()
    {
        var rig = new Rig();
        var token = await rig.CreateToken();
        for (int i = 0; i < 3; i++)
        {
            var g = await rig.Send("GET", "/s/" + token, null);
            Assert.Contains("200 OK", g.Head);
            Assert.Contains("data-mode=\"tap\"", g.Text);
            Assert.DoesNotContain("statocyst://track", g.Text); // the item id is never on the tap page or its preview
            Assert.DoesNotContain(ItemId, g.Text);
            Assert.Contains("og:title", g.Text);
            Assert.Contains("Tone &lt;b&gt;", g.Text); // escaped
            Assert.DoesNotContain("/stream\"", g.Text.Replace("data-base", string.Empty)); // no media URL in the page itself
            Assert.Contains("Content-Security-Policy", g.Head);
            Assert.Contains("Referrer-Policy: no-referrer", g.Head);
            Assert.Contains("Cache-Control: no-store", g.Head);
            Assert.Null(rig.Store.FindByToken(token)!.ConsumedAt);
        }

        var p = await rig.Send("POST", $"/s/{token}/play", null, Play());
        Assert.Contains("204", p.Head);
        Assert.Matches(@"Set-Cookie: sc_[0-9a-f]{32}=[A-Za-z0-9_-]{43}; Path=/s/; Max-Age=14400; HttpOnly; Secure; SameSite=Strict", p.Head);
        Assert.Equal(1, rig.Media.Prefetched);

        var again = await rig.Send("POST", $"/s/{token}/play", null, Play());
        Assert.Contains("404", again.Head);
        var gone = await rig.Send("GET", "/s/" + token, null);
        Assert.Contains("404", gone.Head);
        Assert.Contains("used or has expired", gone.Text);
    }

    [Fact]
    public async Task Play_requires_same_origin()
    {
        var rig = new Rig();
        var token = await rig.CreateToken();
        foreach (var hs in new[]
                 {
                     Array.Empty<string>(),
                     new[] { "Origin: https://evil.example", "X-Statocyst-Share: 1" },
                     new[] { $"Origin: https://{Host}" }, // no custom header
                     new[] { "Origin: null", "X-Statocyst-Share: 1" },
                     new[] { "Sec-Fetch-Site: cross-site", "X-Statocyst-Share: 1" },
                 })
        {
            var r = await rig.Send("POST", $"/s/{token}/play", null, hs);
            Assert.Contains("403", r.Head);
        }

        Assert.Null(rig.Store.FindByToken(token)!.ConsumedAt);
        var ok = await rig.Send("POST", $"/s/{token}/play", null, new[] { "Sec-Fetch-Site: same-origin", "X-Statocyst-Share: 1" });
        Assert.Contains("204", ok.Head);
        var get = await rig.Send("POST", $"/s/{token}", null, Play());
        Assert.Contains("405", get.Head);
    }

    [Fact]
    public async Task Stream_while_transcoding_is_live_200_and_ranges_return_after_completion()
    {
        var rig = new Rig();
        var file = Path.GetTempFileName();
        File.WriteAllBytes(file, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 });
        rig.Media.File = file;
        rig.Media.Writing = new TaskCompletionSource<bool>();
        rig.Media.Cached = false;
        var token = await rig.CreateToken();
        var p = await rig.Send("POST", $"/s/{token}/play", null, Play());
        var cookie = System.Text.RegularExpressions.Regex.Match(p.Head, @"Set-Cookie: (sc_[0-9a-f]{32}=[A-Za-z0-9_-]{43})").Groups[1].Value;

        var st = await rig.Send("GET", $"/s/{token}/status", null, new[] { "Cookie: " + cookie });
        Assert.Contains("\"seekable\":false", st.Text);

        // Safari's probe: a Range request is answered with a plain 200 that does not wait for the transcode
        rig.Media.Writing.SetResult(true);
        var live = await rig.Send("GET", $"/s/{token}/stream", null, new[] { "Cookie: " + cookie, "Range: bytes=0-1" });
        Assert.Contains("200 OK", live.Head);
        Assert.Contains("Accept-Ranges: none", live.Head);
        Assert.DoesNotContain("Content-Length", live.Head);
        Assert.Contains("Connection: close", live.Head);
        Assert.Equal(InterceptResult.Close, live.R);
        Assert.Equal(10, Encoding.Latin1.GetBytes(live.Text).Length);

        rig.Media.Writing = null;
        rig.Media.Cached = true;
        var range = await rig.Send("GET", $"/s/{token}/stream", null, new[] { "Cookie: " + cookie, "Range: bytes=2-3" });
        Assert.Contains("206 Partial Content", range.Head);
        Assert.Contains("Content-Range: bytes 2-3/10", range.Head);
        var st2 = await rig.Send("GET", $"/s/{token}/status", null, new[] { "Cookie: " + cookie });
        Assert.Contains("\"seekable\":true", st2.Text);
    }

    [Fact]
    public async Task Cookie_session_shows_player_and_streams_ranges_only_for_its_own_share()
    {
        var rig = new Rig();
        var file = Path.GetTempFileName();
        File.WriteAllBytes(file, Enumerable.Range(0, 1000).Select(i => (byte)i).ToArray());
        rig.Media.File = file;
        var t1 = await rig.CreateToken();
        var t2 = await rig.CreateToken();

        var noCookie = await rig.Send("GET", $"/s/{t1}/stream", null);
        Assert.Contains("404", noCookie.Head);

        var p = await rig.Send("POST", $"/s/{t1}/play", null, Play());
        var cookie = System.Text.RegularExpressions.Regex.Match(p.Head, @"Set-Cookie: (sc_[0-9a-f]{32}=[A-Za-z0-9_-]{43})").Groups[1].Value;

        var page = await rig.Send("GET", "/s/" + t1, null, new[] { "Cookie: " + cookie });
        Assert.Contains("data-mode=\"player\"", page.Text);
        Assert.Contains($"href=\"statocyst://track/{ItemId}?host={Host}\"", page.Text); // deep link only in player mode
        Assert.Contains($"X-Statocyst-Open: statocyst://track/{ItemId}?host={Host}", p.Head);

        var range = await rig.Send("GET", $"/s/{t1}/stream", null, new[] { "Cookie: " + cookie, "Range: bytes=10-19" });
        Assert.Contains("206 Partial Content", range.Head);
        Assert.Contains("Content-Range: bytes 10-19/1000", range.Head);
        Assert.Contains("Content-Length: 10", range.Head);

        // the other (unconsumed) share's stream is not opened by the first share's cookie
        var other = await rig.Send("GET", $"/s/{t2}/stream", null, new[] { "Cookie: " + cookie });
        Assert.Contains("404", other.Head);
        var otherPage = await rig.Send("GET", "/s/" + t2, null, new[] { "Cookie: " + cookie });
        Assert.Contains("data-mode=\"tap\"", otherPage.Text);

        var unsat = await rig.Send("GET", $"/s/{t1}/stream", null, new[] { "Cookie: " + cookie, "Range: bytes=5000-" });
        Assert.Contains("416", unsat.Head);

        // revoking ends the session
        var id = rig.Store.List(null).First(s => s.ConsumedAt is not null).Id;
        rig.Store.Revoke(id, null);
        var after = await rig.Send("GET", $"/s/{t1}/stream", null, new[] { "Cookie: " + cookie });
        Assert.Contains("404", after.Head);
        File.Delete(file);
    }

    [Fact]
    public async Task Shares_follow_the_jellyfin_user_across_repair()
    {
        var rig = new Rig();
        await rig.CreateToken();
        var id = rig.Store.List(null).Single().Id;
        var repaired = new DeviceRecord { Id = "dev-new" };
        var tok = new[] { "X-Emby-Token: good" };
        Assert.Contains(id, (await rig.Send("GET", "/StatocystRelay/Shares", repaired, tok)).Text);
        Assert.Contains("204", (await rig.Send("DELETE", "/StatocystRelay/Shares/" + id, repaired, tok)).Head);
    }

    [Fact]
    public async Task Other_user_cannot_list_or_revoke()
    {
        var rig = new Rig();
        await rig.CreateToken();
        var id = rig.Store.List(null).Single().Id;
        Assert.Empty(rig.Store.ListOwned("dev-x", "user2"));
        Assert.False(rig.Store.RevokeOwned(id, "dev-x", "user2"));
        Assert.Empty(rig.Store.ListOwned("dev1", "user2"));
        Assert.False(rig.Store.RevokeOwned(id, "dev1", "user2"));
        Assert.Single(rig.Store.ListOwned("dev1", "user1"));
    }

    [Fact]
    public async Task Legacy_ownerless_share_stays_with_its_device_and_is_backfilled()
    {
        var rig = new Rig();
        var (rec, _) = rig.Store.Create(ItemId, "dev1", string.Empty, "t", null, TimeSpan.FromHours(1));
        Assert.Single(rig.Store.ListOwned("dev1", "user1"));
        Assert.Empty(rig.Store.ListOwned("dev2", "user1"));
        var list = await rig.Send("GET", "/StatocystRelay/Shares", rig.Device, new[] { "X-Emby-Token: good" });
        Assert.Contains(rec.Id, list.Text);
        Assert.Equal("user1", rig.Store.List(null).Single().UserId);
        Assert.Single(rig.Store.ListOwned("dev-new", "user1"));
    }

    [Fact]
    public async Task Sender_api_checks_token_item_rate_and_ownership()
    {
        var rig = new Rig();
        var noTok = await rig.Send("POST", "/StatocystRelay/Shares", rig.Device, null, $"{{\"itemId\":\"{ItemId}\"}}");
        Assert.Contains("401", noTok.Head);
        var badTok = await rig.Send("POST", "/StatocystRelay/Shares", rig.Device, new[] { "X-Emby-Token: bad" }, $"{{\"itemId\":\"{ItemId}\"}}");
        Assert.Contains("403", badTok.Head);
        var badItem = await rig.Send("POST", "/StatocystRelay/Shares", rig.Device, new[] { "X-Emby-Token: good" }, $"{{\"itemId\":\"{Guid.NewGuid():N}\"}}");
        Assert.Contains("403", badItem.Head);
        var badBody = await rig.Send("POST", "/StatocystRelay/Shares", rig.Device, new[] { "X-Emby-Token: good" }, "{\"itemId\":\"" + ItemId + "\",\"expiresInHours\":99999}");
        Assert.Contains("400", badBody.Head);

        var token = await rig.CreateToken();
        var list = await rig.Send("GET", "/StatocystRelay/Shares", rig.Device);
        Assert.Contains("\"status\":\"active\"", list.Text);
        Assert.DoesNotContain(token, list.Text);
        var id = rig.Store.List("dev1").Single().Id;

        var other = new DeviceRecord { Id = "dev2" };
        Assert.Contains("[]", (await rig.Send("GET", "/StatocystRelay/Shares", other)).Text);
        Assert.Contains("404", (await rig.Send("DELETE", "/StatocystRelay/Shares/" + id, other)).Head);
        Assert.Contains("204", (await rig.Send("DELETE", "/StatocystRelay/Shares/" + id, rig.Device)).Head);
        Assert.Contains("404", (await rig.Send("GET", "/s/" + token, null)).Head);

        for (int i = 0; i < ShareLimits.CreatesPerWindow - 1; i++)
        {
            await rig.CreateToken();
        }

        var limited = await rig.Send("POST", "/StatocystRelay/Shares", rig.Device, new[] { "X-Emby-Token: good" }, $"{{\"itemId\":\"{ItemId}\"}}");
        Assert.Contains("429", limited.Head);
    }

    [Fact]
    public async Task Sharing_switched_off_refuses_everything()
    {
        var rig = new Rig();
        var token = await rig.CreateToken();
        rig.Allowed = false;
        Assert.Contains("404", (await rig.Send("GET", "/s/" + token, null)).Head);
        Assert.Contains("403", (await rig.Send("POST", "/StatocystRelay/Shares", rig.Device, new[] { "X-Emby-Token: good" }, $"{{\"itemId\":\"{ItemId}\"}}")).Head);
    }

    [Fact]
    public async Task Repeated_bad_tokens_are_rate_limited_per_client()
    {
        var rig = new Rig();
        var bad = ShareStore.NewSecret();
        for (int i = 0; i < 30; i++)
        {
            Assert.Contains("404", (await rig.Send("GET", "/s/" + bad, null)).Head);
        }

        Assert.Contains("429", (await rig.Send("GET", "/s/" + bad, null)).Head);
    }
}

public class ShareLiveStreamTests
{
    [Fact]
    public void Open_link_escapes_the_host()
    {
        Assert.Equal("statocyst://track/abc?host=a.b%3A8443", ShareHandler.OpenLink("abc", "a.b:8443"));
    }

    [Fact]
    public async Task Growing_file_is_tailed_until_the_writer_finishes()
    {
        var path = Path.GetTempFileName();
        var done = new TaskCompletionSource<bool>();
        await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var sink = new MemoryStream();
        var tail = GrowingFile.TailAsync(fs, done.Task, sink, TimeSpan.FromMilliseconds(10), CancellationToken.None);
        await using (var w = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite))
        {
            await w.WriteAsync(new byte[] { 1, 2, 3 });
            await w.FlushAsync();
            await Task.Delay(60);
            Assert.False(tail.IsCompleted);
            await w.WriteAsync(new byte[] { 4, 5 });
            await w.FlushAsync();
        }

        done.SetResult(true);
        Assert.True(await tail.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Equal(new byte[] { 1, 2, 3, 4, 5 }, sink.ToArray()); // bytes written just before completion are not lost
    }

    [Fact]
    public async Task Tail_reports_a_failed_writer_and_stops_on_cancel()
    {
        var path = Path.GetTempFileName();
        File.WriteAllBytes(path, new byte[] { 9 });
        await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        Assert.False(await GrowingFile.TailAsync(fs, Task.FromResult(false), new MemoryStream(), TimeSpan.FromMilliseconds(10), CancellationToken.None));

        using var cts = new CancellationTokenSource(50);
        await using var fs2 = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => GrowingFile.TailAsync(fs2, new TaskCompletionSource<bool>().Task, new MemoryStream(), TimeSpan.FromMilliseconds(10), cts.Token));
    }
}
