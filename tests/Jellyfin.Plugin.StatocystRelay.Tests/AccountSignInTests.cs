using Jellyfin.Plugin.StatocystRelay.Account;
using Jellyfin.Plugin.StatocystRelay.Ot;
using Xunit;

namespace Jellyfin.Plugin.StatocystRelay.Tests;

public sealed class AccountSignInTests : IDisposable
{
    private const string Sid = "0123456789abcdef0123456789abcdef";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sr-acct-" + Guid.NewGuid().ToString("N"));
    private readonly OtKey _key = new("kid-1");
    private readonly DateTimeOffset _now = OtTokens.Now;
    private readonly JellyfinAssertionVerifier _verifier;
    private readonly FakeUsers _users = new();
    private readonly FakeSessions _sessions = new();
    private AccountSettings _settings = new(true, false);
    private AccountLinkStore _store;
    private AccountService _svc;

    public AccountSignInTests()
    {
        var keys = new OtKeyStore((_, _) => Task.FromResult(OtKey.Jwks(_key)), () => _now);
        _verifier = new JellyfinAssertionVerifier(
            new OtJwtVerifier(keys, () => _now),
            new JtiCache(() => _now),
            () => new OtEndpoints("https://ot.example.test/api/oauth", OtTokens.Issuer, OtTokens.Jwks),
            () => Sid,
            () => _now);
        _store = AccountLinkStore.Open(_dir);
        _svc = NewService();
    }

    public void Dispose() => Directory.Delete(_dir, true);

    private AccountService NewService() => new(_verifier, _store, _users, _sessions, () => _settings, new FixedWindowRateLimiter(20, TimeSpan.FromMinutes(1), () => _now));

    private string Assertion(Action<Dictionary<string, object?>>? edit = null, string typ = "statocyst-jellyfin+jwt", OtKey? signer = null, bool corrupt = false, string sub = OtTokens.Sub)
    {
        var n = _now.ToUnixTimeSeconds();
        var c = new Dictionary<string, object?>
        {
            ["iss"] = OtTokens.Issuer,
            ["sub"] = sub,
            ["aud"] = "jellyfin:" + Sid,
            ["iat"] = n,
            ["nbf"] = n,
            ["exp"] = n + 60,
            ["jti"] = Guid.NewGuid().ToString("N"),
        };
        edit?.Invoke(c);
        var k = signer ?? _key;
        return k.Sign(OtTokens.Header(k, typ: typ), c, corrupt);
    }

    private static readonly AccountClient Client = new("Statocyst", "Pixel", "dev-1", "2.4.0");

    [Fact]
    public async Task Verifier_accepts_a_good_assertion()
    {
        Assert.Equal(OtTokens.Sub, await _verifier.VerifyAsync(Assertion(), default));
    }

    [Fact]
    public async Task Verifier_accepts_within_leeway()
    {
        var n = _now.ToUnixTimeSeconds();
        Assert.Equal(OtTokens.Sub, await _verifier.VerifyAsync(Assertion(c => { c["nbf"] = n + 25; c["iat"] = n + 25; }), default));
        Assert.Equal(OtTokens.Sub, await _verifier.VerifyAsync(Assertion(c => c["exp"] = n - 25), default));
    }

    [Theory]
    [InlineData("sig")]
    [InlineData("typ")]
    [InlineData("aud")]
    [InlineData("expired")]
    [InlineData("nbf")]
    [InlineData("iss")]
    [InlineData("wrongkey")]
    public async Task Verifier_rejects(string what)
    {
        var n = _now.ToUnixTimeSeconds();
        var token = what switch
        {
            "sig" => Assertion(corrupt: true),
            "typ" => Assertion(typ: "statocyst-pair+jwt"),
            "aud" => Assertion(c => c["aud"] = "jellyfin:ffffffffffffffffffffffffffffffff"),
            "expired" => Assertion(c => c["exp"] = n - 31),
            "nbf" => Assertion(c => c["nbf"] = n + 31),
            "iss" => Assertion(c => c["iss"] = "https://evil.example"),
            _ => Assertion(signer: new OtKey("kid-1")),
        };
        await Assert.ThrowsAsync<OtJwtException>(() => _verifier.VerifyAsync(token, default));
    }

    [Fact]
    public async Task Verifier_rejects_a_replayed_jti()
    {
        var t = Assertion(c => c["jti"] = "same");
        await _verifier.VerifyAsync(t, default);
        var e = await Assert.ThrowsAsync<OtJwtException>(() => _verifier.VerifyAsync(t, default));
        Assert.Equal("replay", e.Reason);
    }

    [Fact]
    public void Sid_is_lowercase_without_dashes() =>
        Assert.Equal(Sid, JellyfinAssertionVerifier.NormalizeSid("01234567-89AB-CDEF-0123-456789ABCDEF"));

    [Fact]
    public void Link_store_round_trips_and_relink_replaces()
    {
        var u1 = Guid.NewGuid();
        var u2 = Guid.NewGuid();
        Assert.Empty(_store.Link("sub-a", u1, _now));
        _store.AddToken("sub-a", "tok1");
        var reopened = AccountLinkStore.Open(_dir);
        Assert.Equal(u1, reopened.Get("sub-a")!.UserId);
        Assert.Equal(new[] { "tok1" }, reopened.Get("sub-a")!.Tokens);
        Assert.Equal(new[] { "tok1" }, reopened.Link("sub-a", u2, _now.AddDays(1)));
        var l = Assert.Single(reopened.List());
        Assert.Equal(u2, l.UserId);
        Assert.Empty(l.Tokens);
        Assert.Equal(_now.AddDays(1), l.LinkedAt);
        Assert.NotNull(reopened.Remove("sub-a"));
        Assert.Null(AccountLinkStore.Open(_dir).Get("sub-a"));
    }

    [Fact]
    public async Task Link_then_signin_creates_a_session_and_unlink_revokes_it()
    {
        var u = _users.Add("alice", admin: false);
        var r = await _svc.LinkAsync(u.Id, Assertion(), _now, default);
        Assert.Equal(200, r.Status);
        Assert.Equal(u.Id, _store.Get(OtTokens.Sub)!.UserId);

        var s = await _svc.SignInAsync(Assertion(), Client, "10.0.0.1", default);
        Assert.Equal(200, s.Status);
        Assert.Equal(1, _sessions.Created);
        Assert.Single(_store.Get(OtTokens.Sub)!.Tokens);

        Assert.True(await _svc.UnlinkAsync(_svc.List().Select(x => (string)x.GetType().GetProperty("id")!.GetValue(x)!).Single()));
        Assert.Single(_sessions.Revoked);
        Assert.Null(_store.Get(OtTokens.Sub));
    }

    [Fact]
    public async Task SignIn_not_linked_is_404()
    {
        var r = await _svc.SignInAsync(Assertion(), Client, "10.0.0.1", default);
        Assert.Equal(404, r.Status);
        Assert.Contains("not_linked", System.Text.Json.JsonSerializer.Serialize(r.Body));
        Assert.Equal(0, _sessions.Created);
    }

    [Fact]
    public async Task SignIn_bad_assertion_is_401_without_detail()
    {
        var r = await _svc.SignInAsync(Assertion(corrupt: true), Client, "10.0.0.1", default);
        Assert.Equal(401, r.Status);
        Assert.Equal("{\"error\":\"invalid_assertion\"}", System.Text.Json.JsonSerializer.Serialize(r.Body));
    }

    [Fact]
    public async Task SignIn_disabled_or_deleted_user_is_403()
    {
        var u = _users.Add("bob", admin: false);
        _store.Link(OtTokens.Sub, u.Id, _now);
        _users.Disable(u.Id);
        Assert.Equal(403, (await _svc.SignInAsync(Assertion(), Client, "ip", default)).Status);
        _users.Remove(u.Id);
        Assert.Equal(403, (await _svc.SignInAsync(Assertion(), Client, "ip", default)).Status);
    }

    [Fact]
    public async Task Admin_is_refused_unless_allowed()
    {
        var admin = _users.Add("root", admin: true);
        var r = await _svc.LinkAsync(admin.Id, Assertion(), _now, default);
        Assert.Equal(403, r.Status);
        Assert.Contains("admin_not_allowed", System.Text.Json.JsonSerializer.Serialize(r.Body));
        Assert.Null(_store.Get(OtTokens.Sub));

        _settings = new AccountSettings(true, true);
        Assert.Equal(200, (await _svc.LinkAsync(admin.Id, Assertion(), _now, default)).Status);
        _settings = new AccountSettings(true, false);
        Assert.Equal(403, (await _svc.SignInAsync(Assertion(), Client, "ip", default)).Status);
    }

    [Fact]
    public async Task Disabled_feature_answers_404()
    {
        _settings = new AccountSettings(false, false);
        var u = _users.Add("carol", admin: false);
        Assert.Equal(404, (await _svc.LinkAsync(u.Id, Assertion(), _now, default)).Status);
        Assert.Equal(404, (await _svc.SignInAsync(Assertion(), Client, "ip", default)).Status);
    }

    [Fact]
    public async Task SignIn_is_rate_limited_per_ip()
    {
        for (var i = 0; i < 20; i++)
        {
            Assert.Equal(404, (await _svc.SignInAsync(Assertion(), Client, "1.1.1.1", default)).Status);
        }

        Assert.Equal(429, (await _svc.SignInAsync(Assertion(), Client, "1.1.1.1", default)).Status);
        Assert.Equal(404, (await _svc.SignInAsync(Assertion(), Client, "2.2.2.2", default)).Status);
    }

    private sealed class FakeUsers : IAccountUsers
    {
        private readonly Dictionary<Guid, AccountUser> _u = new();

        public AccountUser Add(string name, bool admin)
        {
            var u = new AccountUser(Guid.NewGuid(), name, admin, false);
            _u[u.Id] = u;
            return u;
        }

        public void Disable(Guid id) => _u[id] = _u[id] with { IsDisabled = true };

        public void Remove(Guid id) => _u.Remove(id);

        public AccountUser? Find(Guid id) => _u.GetValueOrDefault(id);
    }

    private sealed class FakeSessions : IAccountSessions
    {
        public int Created { get; private set; }

        public List<string> Revoked { get; } = new();

        public Task<AccountSession> CreateAsync(AccountUser user, AccountClient client, string? remoteIp)
        {
            Created++;
            return Task.FromResult(new AccountSession(new { AccessToken = "t" + Created }, "t" + Created));
        }

        public Task RevokeAsync(string accessToken)
        {
            Revoked.Add(accessToken);
            return Task.CompletedTask;
        }
    }
}
