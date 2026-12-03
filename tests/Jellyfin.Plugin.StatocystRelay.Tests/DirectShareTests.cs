using System.Text;
using System.Text.Json;
using Jellyfin.Plugin.StatocystRelay.Http;
using Jellyfin.Plugin.StatocystRelay.Sharing;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Jellyfin.Plugin.StatocystRelay.Tests;

public class PublicHostTests
{
    [Theory]
    [InlineData("music.example.com", true)]
    [InlineData("Music.Example.COM", true)]
    [InlineData("music.example.com.", true)]
    [InlineData("a.b.c.example.co.uk", true)]
    [InlineData("xn--bcher-kva.example", true)]
    [InlineData("bücher.example", true)]
    [InlineData("localhost", false)]
    [InlineData("foo.localhost", false)]
    [InlineData("jellyfin", false)]
    [InlineData("nas.local", false)]
    [InlineData("nas.lan", false)]
    [InlineData("nas.home.arpa", false)]
    [InlineData("nas.internal", false)]
    [InlineData("nas.localdomain", false)]
    [InlineData("localdomain", false)]
    [InlineData("192.168.1.10", false)]
    [InlineData("8.8.8.8", false)]
    [InlineData("10.0.0", false)]
    [InlineData("::1", false)]
    [InlineData("[::1]", false)]
    [InlineData("2001:db8::1", false)]
    [InlineData("-bad.example.com", false)]
    [InlineData("bad_name.example.com", false)]
    [InlineData("a..example.com", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Host_table(string? host, bool expected) => Assert.Equal(expected, PublicHost.IsPublicDnsName(host));

    [Theory]
    [InlineData(null, null, "https", "music.example.com", "", "https://music.example.com")]
    [InlineData(null, null, "https", "music.example.com:443", "", "https://music.example.com")]
    [InlineData(null, null, "https", "music.example.com:8920", "/jf", "https://music.example.com:8920/jf")]
    [InlineData(null, null, "http", "music.example.com", "", null)]
    [InlineData(null, null, "https", "192.168.1.5:8920", "", null)]
    [InlineData(null, null, "https", "nas.local", "", null)]
    [InlineData("https://pub.example.org/", "https://other.example.net", "http", "192.168.1.5", "", "https://pub.example.org")]
    [InlineData("http://insecure.example.org", null, "https", "music.example.com", "", "https://music.example.com")]
    [InlineData("", "https://published.example.net/jellyfin/", "http", "192.168.1.5", "", "https://published.example.net/jellyfin")]
    [InlineData("", "http://published.example.net", "http", "192.168.1.5", "", null)]
    public void Base_url_order(string? cfg, string? published, string scheme, string host, string pathBase, string? expected)
    {
        var (url, reason) = PublicHost.ResolveBase(cfg, published, scheme, host, pathBase);
        Assert.Equal(expected, url);
        Assert.Equal(expected is null ? "no_public_url" : null, reason);
    }
}

public class DirectShareTests
{
    private const string Host = "music.example.com";
    private static readonly string ItemId = Guid.NewGuid().ToString("N");

    private sealed class Media : IShareMedia
    {
        public string? File { get; set; }

        public int Prefetched { get; private set; }

        public void Prefetch(string itemId) => Prefetched++;

        public bool IsCached(string itemId) => true;

        public Task<ShareAudio?> OpenAudioAsync(string itemId, CancellationToken ct) => Task.FromResult<ShareAudio?>(File is null ? null : new ShareAudio(File, null));

        public Task<byte[]?> GetArtAsync(string itemId, CancellationToken ct) => Task.FromResult<byte[]?>(null);
    }

    // user1 ("good") may see ItemId; user2 ("nope") is a valid user who may not
    private sealed class Auth : IShareAuthorizer
    {
        public Task<ShareAuthResult?> AuthorizeAsync(string token, string itemId, CancellationToken ct) =>
            Task.FromResult<ShareAuthResult?>(token == "good" && itemId == ItemId ? new ShareAuthResult("user1", "Tone", "Band") : null);

        public Task<string?> GetUserIdAsync(string token, CancellationToken ct) => Task.FromResult<string?>(token switch { "good" => "user1", "nope" => "user2", _ => null });
    }

    private sealed class Rig
    {
        public ShareStore Store = ShareStore.Open(null);
        public Media Media = new();
        public bool Allowed = true;
        public string? Configured;
        public DirectShareService Service;
        public ShareHandler Handler;

        public Rig()
        {
            Service = new DirectShareService(Store, new Auth(), () => Allowed, () => Configured, () => null, NullLogger.Instance);
            Handler = new ShareHandler(Store, Media, new Auth(), () => Allowed, () => null, string.Empty, NullLogger.Instance, prefix: DirectRoute.Prefix, mode: ShareModes.Direct);
        }

        public DirectRequest Req(string? token, string scheme = "https", string host = Host) => new(token, scheme, host, string.Empty);

        public async Task<(string Url, string Token)> Create(string token = "good")
        {
            var r = await Service.CreateAsync(Req(token), ItemId, 24, default);
            Assert.Equal(201, r.Status);
            var url = JsonSerializer.SerializeToDocument(r.Body).RootElement.GetProperty("url").GetString()!;
            Assert.StartsWith($"https://{Host}/StatocystShare/", url);
            return (url, url[(url.LastIndexOf('/') + 1)..]);
        }

        public async Task<(InterceptResult R, string Text, string Head)> Recipient(string method, string path, string[]? headers = null, string ip = "203.0.113.7")
        {
            var sb = new StringBuilder($"{method} {path} HTTP/1.1\r\nHost: {Host}\r\n");
            foreach (var h in headers ?? Array.Empty<string>())
            {
                sb.Append(h).Append("\r\n");
            }

            sb.Append("\r\n");
            var req = HttpHeadParser.ParseRequest(Encoding.Latin1.GetBytes(sb.ToString()));
            var output = new MemoryStream();
            var r = await Handler.HandleShareAsync(new RequestContext(ip, null), req, path.Split('?')[0], output, CancellationToken.None);
            var all = Encoding.UTF8.GetString(output.ToArray());
            int i = all.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            return (r, i < 0 ? string.Empty : all[(i + 4)..], i < 0 ? all : all[..i]);
        }
    }

    private static string[] Play() => new[] { $"Origin: https://{Host}", "X-Statocyst-Share: 1" };

    [Fact]
    public async Task Create_list_delete_with_the_user_token()
    {
        var rig = new Rig();
        var (url, token) = await rig.Create();
        var list = await rig.Service.ListAsync(rig.Req("good"), default);
        var json = JsonSerializer.Serialize(list.Body);
        Assert.Contains("\"mode\":\"direct\"", json);
        Assert.Contains("\"status\":\"active\"", json);
        Assert.DoesNotContain(token, json);

        // another user sees and may delete nothing of it
        Assert.Equal("[]", JsonSerializer.Serialize((await rig.Service.ListAsync(rig.Req("nope"), default)).Body));
        var id = rig.Store.ListDirect("user1").Single().Id;
        Assert.Equal(404, (await rig.Service.DeleteAsync(rig.Req("nope"), id, default)).Status);
        Assert.Equal(204, (await rig.Service.DeleteAsync(rig.Req("good"), id, default)).Status);
        Assert.Equal(404, (await rig.Service.DeleteAsync(rig.Req("good"), id, default)).Status);
        Assert.Equal(404, (await rig.Recipient("GET", "/StatocystShare/" + token)).Head.Contains("404 Not Found") ? 404 : 0);
        Assert.Empty(rig.Store.ListDirect("user1"));
        Assert.StartsWith("https://", url);
    }

    [Fact]
    public async Task Token_is_required_and_must_be_valid()
    {
        var rig = new Rig();
        Assert.Equal(401, (await rig.Service.CreateAsync(rig.Req(null), ItemId, 1, default)).Status);
        Assert.Equal(401, (await rig.Service.CreateAsync(rig.Req("garbage"), ItemId, 1, default)).Status);
        Assert.Equal(401, (await rig.Service.ListAsync(rig.Req(null), default)).Status);
        Assert.Equal(401, (await rig.Service.InfoAsync(rig.Req("garbage"), default)).Status);
        Assert.Equal(400, (await rig.Service.CreateAsync(rig.Req("good"), "nonsense", 1, default)).Status);
        Assert.Equal(400, (await rig.Service.CreateAsync(rig.Req("good"), ItemId, 99999, default)).Status);
    }

    [Fact]
    public async Task Cannot_share_an_item_the_user_cannot_access()
    {
        var rig = new Rig();
        Assert.Equal(403, (await rig.Service.CreateAsync(rig.Req("nope"), ItemId, 1, default)).Status);
        Assert.Equal(403, (await rig.Service.CreateAsync(rig.Req("good"), Guid.NewGuid().ToString("N"), 1, default)).Status);
        Assert.Empty(rig.Store.List(null));
    }

    [Fact]
    public async Task No_public_url_gives_409_and_info_says_disabled()
    {
        var rig = new Rig();
        foreach (var (scheme, host) in new[] { ("http", Host), ("https", "192.168.1.9:8920"), ("https", "nas.local"), ("https", "jellyfin") })
        {
            var c = await rig.Service.CreateAsync(rig.Req("good", scheme, host), ItemId, 1, default);
            Assert.Equal(409, c.Status);
            Assert.Contains("\"error\":\"no_public_url\"", JsonSerializer.Serialize(c.Body));
            var info = JsonSerializer.Serialize((await rig.Service.InfoAsync(rig.Req("good", scheme, host), default)).Body);
            Assert.Contains("\"enabled\":false", info);
            Assert.Contains("\"baseUrl\":null", info);
            Assert.Contains("no_public_url", info);
        }

        Assert.Empty(rig.Store.List(null));

        // an explicit https Public URL fixes it, whatever the request looked like
        rig.Configured = "https://share.example.org";
        var ok = await rig.Service.CreateAsync(rig.Req("good", "http", "192.168.1.9:8096"), ItemId, 1, default);
        Assert.Equal(201, ok.Status);
        Assert.StartsWith("https://share.example.org/StatocystShare/", JsonSerializer.SerializeToDocument(ok.Body).RootElement.GetProperty("url").GetString());
        var good = JsonSerializer.Serialize((await rig.Service.InfoAsync(rig.Req("good", "http", "192.168.1.9"), default)).Body);
        Assert.Contains("\"enabled\":true", good);
        Assert.Contains("\"baseUrl\":\"https://share.example.org\"", good);
    }

    [Fact]
    public async Task Rate_limit_is_per_user_and_sharing_toggle_governs()
    {
        var rig = new Rig();
        for (int i = 0; i < ShareLimits.CreatesPerWindow; i++)
        {
            await rig.Create();
        }

        Assert.Equal(429, (await rig.Service.CreateAsync(rig.Req("good"), ItemId, 1, default)).Status);
        rig.Allowed = false;
        Assert.Equal(403, (await rig.Service.CreateAsync(rig.Req("good"), ItemId, 1, default)).Status);
        Assert.Equal(403, (await rig.Service.ListAsync(rig.Req("good"), default)).Status);
        Assert.Contains("sharing_disabled", JsonSerializer.Serialize((await rig.Service.InfoAsync(rig.Req("good"), default)).Body));
        Assert.Contains("404", (await rig.Recipient("GET", "/StatocystShare/" + ShareStore.NewSecret())).Head);
    }

    [Fact]
    public async Task Direct_token_is_single_use_and_the_cookie_path_is_the_direct_prefix()
    {
        var rig = new Rig();
        var (_, token) = await rig.Create();
        var tap = await rig.Recipient("GET", "/StatocystShare/" + token);
        Assert.Contains("200 OK", tap.Head);
        Assert.Contains("data-mode=\"tap\"", tap.Text);
        Assert.Contains("href=\"/StatocystShare/_/player.css\"", tap.Text);
        Assert.Contains($"https://{Host}/StatocystShare/{token}/art", tap.Text);
        Assert.DoesNotContain("statocyst://track", tap.Text);

        var play = await rig.Recipient("POST", $"/StatocystShare/{token}/play", Play());
        Assert.Contains("204", play.Head);
        Assert.Matches(@"Set-Cookie: sc_[0-9a-f]{32}=[A-Za-z0-9_-]{43}; Path=/StatocystShare/; Max-Age=14400; HttpOnly; Secure; SameSite=Strict", play.Head);
        Assert.Contains($"X-Statocyst-Open: statocyst://track/{ItemId}?host={Host}", play.Head);
        Assert.Equal(1, rig.Media.Prefetched);

        Assert.Contains("404", (await rig.Recipient("POST", $"/StatocystShare/{token}/play", Play())).Head);
        Assert.Contains("404", (await rig.Recipient("GET", "/StatocystShare/" + token)).Head);

        // with the cookie: player and stream
        var cookie = System.Text.RegularExpressions.Regex.Match(play.Head, @"(sc_[0-9a-f]{32}=[A-Za-z0-9_-]{43})").Value;
        var file = Path.GetTempFileName();
        File.WriteAllBytes(file, Enumerable.Range(0, 100).Select(i => (byte)i).ToArray());
        rig.Media.File = file;
        var player = await rig.Recipient("GET", "/StatocystShare/" + token, new[] { "Cookie: " + cookie });
        Assert.Contains("data-mode=\"player\"", player.Text);
        Assert.Contains($"statocyst://track/{ItemId}?host={Host}", player.Text);
        var range = await rig.Recipient("GET", $"/StatocystShare/{token}/stream", new[] { "Cookie: " + cookie, "Range: bytes=10-19" });
        Assert.Contains("206 Partial Content", range.Head);
        Assert.Contains("Content-Range: bytes 10-19/100", range.Head);
        Assert.Contains("404", (await rig.Recipient("GET", $"/StatocystShare/{token}/stream")).Head);
    }

    [Fact]
    public async Task Relay_tokens_do_not_work_on_the_direct_route_and_vice_versa()
    {
        var rig = new Rig();
        var (_, relayToken) = rig.Store.Create(ItemId, "dev1", "user1", "t", null, TimeSpan.FromHours(1));
        Assert.Contains("404", (await rig.Recipient("GET", "/StatocystShare/" + relayToken)).Head);
        Assert.Contains("404", (await rig.Recipient("POST", $"/StatocystShare/{relayToken}/play", Play())).Head);
        Assert.Null(rig.Store.FindByToken(relayToken)!.ConsumedAt);

        var (_, direct) = await rig.Create();
        var relayHandler = new ShareHandler(rig.Store, rig.Media, new Auth(), () => true, () => Host, string.Empty, NullLogger.Instance);
        var req = HttpHeadParser.ParseRequest(Encoding.Latin1.GetBytes($"GET /s/{direct} HTTP/1.1\r\nHost: {Host}\r\n\r\n"));
        var o = new MemoryStream();
        await relayHandler.HandleShareAsync(new RequestContext("1.2.3.4", null), req, "/s/" + direct, o, default);
        Assert.Contains("404", Encoding.UTF8.GetString(o.ToArray()));
    }

    [Fact]
    public async Task Play_requires_same_origin_and_path_base_is_in_cookie_and_assets()
    {
        var rig = new Rig();
        var (_, token) = await rig.Create();
        Assert.Contains("403", (await rig.Recipient("POST", $"/StatocystShare/{token}/play", new[] { "Origin: https://evil.example", "X-Statocyst-Share: 1" })).Head);
        Assert.Contains("403", (await rig.Recipient("POST", $"/StatocystShare/{token}/play")).Head);

        var req = HttpHeadParser.ParseRequest(Encoding.Latin1.GetBytes($"POST /StatocystShare/{token}/play HTTP/1.1\r\nHost: {Host}\r\nOrigin: https://{Host}\r\nX-Statocyst-Share: 1\r\n\r\n"));
        var o = new MemoryStream();
        await rig.Handler.HandleShareAsync(new RequestContext("1.2.3.4", null, "/jf"), req, $"/StatocystShare/{token}/play", o, default);
        Assert.Contains("Path=/jf/StatocystShare/;", Encoding.UTF8.GetString(o.ToArray()));
    }

    [Fact]
    public async Task Bad_tokens_are_rate_limited_per_resolved_client_address()
    {
        var rig = new Rig();
        for (int i = 0; i < 30; i++)
        {
            await rig.Recipient("GET", "/StatocystShare/" + ShareStore.NewSecret(), ip: "198.51.100.1");
        }

        Assert.Contains("429", (await rig.Recipient("GET", "/StatocystShare/" + ShareStore.NewSecret(), ip: "198.51.100.1")).Head);
        Assert.Contains("404", (await rig.Recipient("GET", "/StatocystShare/" + ShareStore.NewSecret(), ip: "198.51.100.2")).Head);
    }

    [Fact]
    public async Task Raw_response_stream_replays_status_headers_and_body()
    {
        var body = new MemoryStream();
        int status = 0;
        var headers = new List<KeyValuePair<string, string>>();
        await using (var raw = new RawResponseStream((s, h) => { status = s; headers = h; }, body))
        {
            var bytes = Encoding.Latin1.GetBytes("HTTP/1.1 206 Partial Content\r\nContent-Type: audio/mp4\r\nSet-Cookie: a=b; Path=/x/\r\n\r\nhel");
            await raw.WriteAsync(bytes.AsMemory(0, 20)); // split inside the head
            Assert.Equal(0, status);
            await raw.WriteAsync(bytes.AsMemory(20));
            await raw.WriteAsync("lo"u8.ToArray());
        }

        Assert.Equal(206, status);
        Assert.Contains(headers, h => h.Key == "Set-Cookie" && h.Value == "a=b; Path=/x/");
        Assert.Equal("hello", Encoding.UTF8.GetString(body.ToArray()));
    }
}
