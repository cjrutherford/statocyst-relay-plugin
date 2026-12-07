using System.Reflection;
using Jellyfin.Plugin.StatocystRelay.Connector;
using Jellyfin.Plugin.StatocystRelay.Ot;
using Microsoft.AspNetCore.Authorization;
using Xunit;

namespace Jellyfin.Plugin.StatocystRelay.Tests;

public sealed class OtSignInTests
{
    private sealed class MemCfg : IOtConfig
    {
        public OtEndpoints Endpoints { get; set; } = OtEndpoints.From(null, OtTokens.Issuer, OtTokens.Jwks);

        public OtAccount? Account { get; private set; }

        public string ClientName => "Test Jellyfin";

        public void SetAccount(OtAccount? a) => Account = a;
    }

    private readonly MemCfg _cfg = new();
    private readonly OtKey _key = new("kid-1");
    private DateTimeOffset _now = OtTokens.Now;
    private readonly List<string> _claims = new();
    private Func<string, ClaimResult> _claimFn = _ => new ClaimResult(true, OtTokens.Tunnel, "https://x");
    private readonly Queue<(int, object)> _tokenReplies = new();
    private object _device = new { device_code = "DEV-SECRET", user_code = "ABCD-1234", verification_uri = "https://optimistic-tanuki.com/device", verification_uri_complete = "https://optimistic-tanuki.com/device?c=ABCD-1234", expires_in = 600, interval = 5 };
    private readonly FakeHandler _http;
    private readonly OtSignIn _s;

    public OtSignInTests()
    {
        _cfg.Endpoints = new OtEndpoints("https://optimistic-tanuki.com/api/oauth", OtTokens.Issuer, OtTokens.Jwks);
        var keys = new OtKeyStore((_, _) => Task.FromResult(OtKey.Jwks(_key)), () => _now);
        _http = new FakeHandler((r, _) => r.RequestUri!.AbsolutePath.EndsWith("/device/code")
            ? FakeHandler.Json(200, _device)
            : (_tokenReplies.Count > 0 ? Reply(_tokenReplies.Dequeue()) : FakeHandler.Json(400, new { error = "authorization_pending" })));
        _s = new OtSignIn(new HttpClient(_http), _cfg, new OtJwtVerifier(keys, () => _now), (t, _) => { _claims.Add(t); return Task.FromResult(_claimFn(t)); }, () => _now);
    }

    private static HttpResponseMessage Reply((int S, object B) r) => FakeHandler.Json(r.S, r.B);

    private string Access(Dictionary<string, object?>? c = null) => _key.Sign(OtTokens.Header(_key, "EdDSA", "JWT"), c ?? OtTokens.Access());

    private async Task<SignInPoll> PollLater(int seconds = 6)
    {
        _now += TimeSpan.FromSeconds(seconds);
        return await _s.PollAsync(default);
    }

    [Fact]
    public async Task StartCallsOtDirectlyAndNeverReturnsTheDeviceCode()
    {
        var st = await _s.StartAsync(default);
        Assert.Equal("ABCD-1234", st.UserCode);
        Assert.Contains("ABCD-1234", st.VerificationUriComplete);
        Assert.Equal("https://optimistic-tanuki.com/api/oauth/device/code", _http.Requests[0].Url);
        Assert.Contains("client_id=statocyst", _http.Requests[0].Body);
        Assert.DoesNotContain("DEV-SECRET", System.Text.Json.JsonSerializer.Serialize(st));
        Assert.DoesNotContain("DEV-SECRET", System.Text.Json.JsonSerializer.Serialize(_s.Status()));
    }

    [Fact]
    public async Task VerificationUriOnAnotherHostIsRefused()
    {
        _device = new { device_code = "d", user_code = "U", verification_uri = "https://evil.example/x", verification_uri_complete = "https://evil.example/x", expires_in = 600, interval = 5 };
        var e = await Assert.ThrowsAsync<OtSignInException>(() => _s.StartAsync(default));
        Assert.Equal("bad_device_response", e.Code);
    }

    [Fact]
    public async Task PollIsPendingThenLinksTheAccountAndClaims()
    {
        await _s.StartAsync(default);
        Assert.Equal("pending", (await PollLater()).Status);
        var token = Access();
        _tokenReplies.Enqueue((200, new { access_token = token, token_type = "Bearer" }));
        var p = await PollLater();
        Assert.Equal("linked", p.Status);
        Assert.Equal("me@example.test", p.Email);
        Assert.Equal(new[] { token }, _claims);
        Assert.Equal(new OtAccount(OtTokens.Sub, OtTokens.Issuer, OtTokens.Jwks, "me@example.test"), _cfg.Account);
        Assert.Equal("none", (await _s.PollAsync(default)).Status); // device code is single use
        Assert.True(_s.Status().Linked);
    }

    [Fact]
    public async Task PollingEarlierThanTheIntervalDoesNotHitOt()
    {
        await _s.StartAsync(default);
        var n = _http.Requests.Count;
        await _s.PollAsync(default);
        await _s.PollAsync(default);
        Assert.Equal(n, _http.Requests.Count);
    }

    [Fact]
    public async Task SlowDownIncreasesTheInterval()
    {
        await _s.StartAsync(default);
        _tokenReplies.Enqueue((400, new { error = "slow_down" }));
        var p = await PollLater();
        Assert.Equal("pending", p.Status);
        Assert.Equal(10, p.Interval);
        var n = _http.Requests.Count;
        await PollLater(6); // inside the new interval
        Assert.Equal(n, _http.Requests.Count);
    }

    [Fact]
    public async Task DeniedAndExpiredEndTheFlow()
    {
        await _s.StartAsync(default);
        _tokenReplies.Enqueue((400, new { error = "access_denied" }));
        Assert.Equal("denied", (await PollLater()).Status);
        Assert.Equal("none", (await _s.PollAsync(default)).Status);

        await _s.StartAsync(default);
        _tokenReplies.Enqueue((400, new { error = "expired_token" }));
        Assert.Equal("expired", (await PollLater()).Status);

        await _s.StartAsync(default);
        Assert.Equal("expired", (await PollLater(601)).Status);
        Assert.Null(_cfg.Account);
    }

    [Fact]
    public async Task TokenWithTheWrongAudienceOrSignatureIsNotAccepted()
    {
        await _s.StartAsync(default);
        _tokenReplies.Enqueue((200, new { access_token = Access(OtTokens.Access(aud: "statocyst-pair")) }));
        var p = await PollLater();
        Assert.Equal("error", p.Status);
        Assert.Equal("token_invalid_aud", p.Error);

        await _s.StartAsync(default);
        _tokenReplies.Enqueue((200, new { access_token = _key.Sign(OtTokens.Header(_key, "EdDSA", "JWT"), OtTokens.Access(), true) }));
        Assert.Equal("token_invalid_signature", (await PollLater()).Error);
        Assert.Null(_cfg.Account);
        Assert.Empty(_claims);
    }

    [Fact]
    public async Task RelayRejectingTheClaimLeavesNothingLinked()
    {
        await _s.StartAsync(default);
        _claimFn = _ => throw new ConnectorHttpException(409, "claim_conflict", null, null, "conflict");
        _tokenReplies.Enqueue((200, new { access_token = Access() }));
        var p = await PollLater();
        Assert.Equal("error", p.Status);
        Assert.Equal("claim_conflict", p.Error);
        Assert.Null(_cfg.Account);
    }

    [Fact]
    public async Task SignOutClearsTheLocalLinkOnly()
    {
        _cfg.SetAccount(new OtAccount("s", "i", "j", "e"));
        _s.SignOut();
        Assert.Null(_cfg.Account);
        Assert.Empty(_http.Requests);
    }

    [Fact]
    public void EveryControllerActionRequiresAnAdmin()
    {
        var t = typeof(OtSignInController);
        foreach (var m in t.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly))
        {
            var a = m.GetCustomAttributes<AuthorizeAttribute>().Concat(t.GetCustomAttributes<AuthorizeAttribute>()).ToList();
            Assert.True(a.Any(x => x.Policy == "RequiresElevation"), m.Name);
        }
    }
}

public sealed class ClaimApiTests
{
    [Fact]
    public async Task ClaimPostsTheTokenWithTheConnectorCredential()
    {
        var h = new FakeHandler((r, _) =>
        {
            Assert.Equal("Bearer", r.Headers.Authorization!.Scheme);
            Assert.Equal("conn-secret", r.Headers.Authorization.Parameter);
            return FakeHandler.Json(200, new { account_linked = true, connector_id = "abcde12345", tunnel_url = "https://abcde12345.t.example" });
        });
        var api = new ConnectorApi(new HttpClient(h));
        var r = await api.ClaimAsync("https://relay.example.test", "conn-secret", "ot.jwt", default);
        Assert.True(r.AccountLinked);
        Assert.Equal("abcde12345", r.ConnectorId);
        Assert.Equal("https://relay.example.test/v1/connectors/claim", h.Requests[0].Url);
        Assert.Contains("\"ot_access_token\":\"ot.jwt\"", h.Requests[0].Body);
    }

    [Fact]
    public async Task ClaimConflictSurfacesTheRelayError()
    {
        var api = new ConnectorApi(new HttpClient(new FakeHandler((_, _) => FakeHandler.Json(409, new { error = "claim_conflict" }))));
        var e = await Assert.ThrowsAsync<ConnectorHttpException>(() => api.ClaimAsync("https://relay.example.test", "t", "x", default));
        Assert.Equal(409, e.Status);
    }
}
