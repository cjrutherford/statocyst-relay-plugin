using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Jellyfin.Plugin.StatocystRelay;
using Jellyfin.Plugin.StatocystRelay.Configuration;
using Jellyfin.Plugin.StatocystRelay.Connector;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace Jellyfin.Plugin.StatocystRelay.Tests;

/// <summary>A scripted control plane (no HTTP): the state machine tests drive it through <see cref="IConnectorApi"/>.</summary>
internal sealed class FakeControlPlane : IConnectorApi
{
    private readonly ECDsa _caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private readonly X509Certificate2 _ca;
    private int _seq;

    public FakeControlPlane()
    {
        var req = new CertificateRequest("CN=test ca", _caKey, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        _ca = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));
    }

    public string State { get; set; } = "unlinked";

    public bool Entitled { get; set; }

    public string? Reason { get; set; } = "no_subscription";

    public string Token { get; private set; } = string.Empty;

    public int Registers { get; private set; }

    public int Selfs { get; private set; }

    public int LinkCodes { get; private set; }

    public int Certs { get; private set; }

    public List<string> Csrs { get; } = new();

    public List<string> Tokens { get; } = new();

    /// <summary>Gets or sets a failure thrown by every call when set.</summary>
    public ConnectorHttpException? Fail { get; set; }

    public ConnectorHttpException? FailSelf { get; set; }

    public TimeSpan CertLifetime { get; set; } = TimeSpan.FromDays(90);

    public DateTimeOffset? TokenIssuedAt { get; set; }

    public bool ForceRotate { get; set; }

    public SuspensionInfo? Suspension { get; set; }

    public int Rotations { get; private set; }

    public ConnectorHttpException? FailRotate { get; set; }

    public string Host => "abcde12345.tunnel.example.test";

    public Task<RegisterResult> RegisterAsync(string baseUrl, string? pluginVersion, string? jellyfinVersion, CancellationToken ct)
    {
        if (Fail is not null) { throw Fail; }
        Registers++;
        Token = "tok-" + Registers + "-secret";
        return Task.FromResult(new RegisterResult("conn-" + Registers, "abcde12345", Token, "ABCD-" + (1000 + Registers), DateTimeOffset.UtcNow.AddMinutes(15)));
    }

    public Task<LinkCodeResult> NewLinkCodeAsync(string baseUrl, string token, CancellationToken ct)
    {
        if (Fail is not null) { throw Fail; }
        if (token != Token) { throw new ConnectorHttpException(401, "unauthorized", null, null, "401"); }
        LinkCodes++;
        return Task.FromResult(new LinkCodeResult("WXYZ-" + (2000 + LinkCodes), DateTimeOffset.UtcNow.AddMinutes(15)));
    }

    public Task<SelfResult> SelfAsync(string baseUrl, string token, string? pluginVersion, string? jellyfinVersion, CancellationToken ct)
    {
        Selfs++;
        Tokens.Add(token);
        if (FailSelf is not null) { throw FailSelf; }
        if (Fail is not null) { throw Fail; }
        if (token != Token) { throw new ConnectorHttpException(401, "unauthorized", null, null, "401"); }
        return Task.FromResult(new SelfResult
        {
            State = State,
            Hostname = State == "linked" ? Host : null,
            Entitled = Entitled,
            Reason = Entitled ? null : Reason,
            Until = Entitled ? DateTimeOffset.UtcNow.AddDays(20) : null,
            AccountEmail = State == "linked" ? "me@example.test" : null,
            LinkCodeExpiresAt = State == "unlinked" ? DateTimeOffset.UtcNow.AddMinutes(10) : null,
            Usage = new UsageInfo("2026-12", 100, 200),
            Limits = new LimitsInfo(10, 1_000_000, 50),
            TokenIssuedAt = TokenIssuedAt,
            RotateToken = ForceRotate,
            Suspension = Suspension,
        });
    }

    public ClaimResult? ClaimResponse { get; set; }

    public ConnectorHttpException? FailClaim { get; set; }

    public List<string> Claims { get; } = new();

    public Task<ClaimResult> ClaimAsync(string baseUrl, string token, string otAccessToken, CancellationToken ct)
    {
        if (FailClaim is not null) { throw FailClaim; }
        if (token != Token) { throw new ConnectorHttpException(401, "invalid_token", null, null, "401"); }
        Claims.Add(otAccessToken);
        return Task.FromResult(ClaimResponse ?? new ClaimResult(true, "abcde12345", "https://abcde12345.tunnel.example.test"));
    }

    public Task<RotateResult> RotateTokenAsync(string baseUrl, string token, CancellationToken ct)
    {
        if (FailRotate is not null) { throw FailRotate; }
        if (token != Token) { throw new ConnectorHttpException(401, "invalid_token", null, null, "401"); }
        Rotations++;
        Token = "rot-" + Rotations + "-secret";
        ForceRotate = false;
        TokenIssuedAt = DateTimeOffset.UtcNow;
        return Task.FromResult(new RotateResult(Token, 600));
    }

    public Task<string> CertificateAsync(string baseUrl, string connectorId, string token, string csrPem, CancellationToken ct)
    {
        if (token != Token) { throw new ConnectorHttpException(401, "unauthorized", null, null, "401"); }
        Certs++;
        Csrs.Add(csrPem);
        var csr = CertificateRequest.LoadSigningRequestPem(csrPem, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        var req = new CertificateRequest(csr.SubjectName, csr.PublicKey, HashAlgorithmName.SHA256);
        foreach (var e in csr.CertificateExtensions) { req.CertificateExtensions.Add(e); }
        var serial = BitConverter.GetBytes(++_seq);
        using var leaf = req.Create(_ca, DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow + CertLifetime, serial);
        return Task.FromResult(leaf.ExportCertificatePem() + "\n" + _ca.ExportCertificatePem() + "\n");
    }
}

internal sealed class FakeTunnel : ITunnelRunner
{
    private readonly object _gate = new();
    private TaskCompletionSource _started = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public int Runs { get; private set; }

    public bool Running { get; private set; }

    public List<TunnelTarget> Targets { get; } = new();

    public Action<byte[]>? Ctrl { get; private set; }

    public async Task RunAsync(TunnelTarget target, Action connected, Action<byte[]> ctrl, CancellationToken ct)
    {
        lock (_gate)
        {
            Runs++;
            Running = true;
            Targets.Add(target);
            Ctrl = ctrl;
            _started.TrySetResult();
        }

        connected();
        try
        {
            await Task.Delay(Timeout.Infinite, ct).ConfigureAwait(false);
        }
        finally
        {
            lock (_gate) { Running = false; }
        }
    }

    public async Task WaitForRunAsync(int runs)
    {
        for (var i = 0; i < 500; i++)
        {
            lock (_gate) { if (Runs >= runs && Running) { return; } }
            await Task.Delay(10);
        }

        throw new TimeoutException($"tunnel did not reach run {runs}");
    }

    public async Task WaitStoppedAsync()
    {
        for (var i = 0; i < 500; i++)
        {
            lock (_gate) { if (!Running) { return; } }
            await Task.Delay(10);
        }

        throw new TimeoutException("tunnel still running");
    }

    public void Send(string json) => Ctrl!(Encoding.UTF8.GetBytes(json));
}

public sealed class ConnectorLifecycleTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "relay-lc-" + Guid.NewGuid().ToString("N"));
    private readonly FakeControlPlane _cp = new();
    private readonly FakeTunnel _tunnel = new();
    private readonly StatusBoard _board = new();
    private readonly ConnectorIdentityStore _ids;
    private readonly CertStore _certs;
    private DateTimeOffset _now = DateTimeOffset.UtcNow;
    private RelaySettings _settings = new() { ControlPlaneUrl = "https://api.example.test", BrokerUrl = "wss://connect.example.test/v1/tunnel", DashboardUrl = "https://example.test" };
    private readonly ConnectorLifecycle _lc;

    public ConnectorLifecycleTests()
    {
        _ids = new ConnectorIdentityStore(_dir);
        _certs = CertStore.Open(_dir);
        _lc = new ConnectorLifecycle(
            _cp, _ids, _certs, _tunnel, () => _settings, _board, NullLogger.Instance,
            new LifecycleOptions { Now = () => _now, Rand = () => 0, Delay = (d, ct) => Task.Delay(1, ct) });
    }

    public void Dispose()
    {
        _ = _lc.StopTunnelAsync();
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private static double Secs(TimeSpan t) => t.TotalSeconds;

    [Fact]
    public async Task FirstStartRegistersAndShowsLinkCode()
    {
        var wait = await _lc.StepAsync(default);
        Assert.Equal(1, _cp.Registers);
        var st = _board.Current;
        Assert.Equal("unlinked", st.State);
        Assert.Equal("ABCD-1001", st.LinkCode);
        Assert.False(st.Linked);
        Assert.Equal(10, Secs(wait));
        Assert.False(_tunnel.Running);
        Assert.Equal("conn-1", _ids.Load()!.ConnectorId);
    }

    [Fact]
    public async Task ClaimSendsTheTokenWithTheConnectorCredentialAndChecksTheTunnelId()
    {
        await _lc.StepAsync(default);
        var r = await _lc.ClaimAsync("ot.jwt.token", default);
        Assert.True(r.AccountLinked);
        Assert.Equal(new[] { "ot.jwt.token" }, _cp.Claims);

        _cp.ClaimResponse = new ClaimResult(true, "someoneelse", null);
        var ex = await Assert.ThrowsAsync<ConnectorHttpException>(() => _lc.ClaimAsync("ot.jwt.token", default));
        Assert.Equal("claim_mismatch", ex.Error);
    }

    [Fact]
    public async Task ClaimBeforeRegistrationIsRefused()
    {
        await Assert.ThrowsAsync<InvalidOperationException>(() => _lc.ClaimAsync("t", default));
    }

    [Fact]
    public async Task SecondStartReusesStoredIdentity()
    {
        await _lc.StepAsync(default);
        var other = new ConnectorLifecycle(_cp, new ConnectorIdentityStore(_dir), _certs, _tunnel, () => _settings, new StatusBoard(), NullLogger.Instance, new LifecycleOptions { Now = () => _now, Rand = () => 0 });
        await other.StepAsync(default);
        Assert.Equal(1, _cp.Registers);
    }

    [Fact]
    public async Task FullFlowUnlinkedLinkedNotEntitledEntitledOnline()
    {
        Assert.Equal(10, Secs(await _lc.StepAsync(default)));

        _cp.State = "linked";
        Assert.Equal(30, Secs(await _lc.StepAsync(default)));
        var st = _board.Current;
        Assert.Equal("not-entitled", st.State);
        Assert.True(st.Linked);
        Assert.False(st.Entitled);
        Assert.Equal("no_subscription", st.EntitlementReason);
        Assert.Equal(0, _cp.Certs);
        Assert.False(_tunnel.Running);
        Assert.Null(_ids.Load()!.LinkCode);

        _cp.Entitled = true;
        Assert.Equal(60, Secs(await _lc.StepAsync(default)));
        Assert.True(_board.Current.Error is null, _board.Current.Error);
        Assert.Equal(1, _cp.Certs);
        await _tunnel.WaitForRunAsync(1);
        st = _board.Current;
        Assert.Equal("online", st.State);
        Assert.True(st.TunnelOnline);
        Assert.Equal(_cp.Host, st.Host);
        Assert.Equal(300, st.BytesIn + st.BytesOut);
        Assert.Equal(1_000_000, st.MonthlyBytesLimit);
        Assert.Equal(_cp.Token, _tunnel.Targets[0].Token);
        Assert.Equal(_cp.Host, _certs.DnsName);

        // another pass keeps the same tunnel and certificate
        await _lc.StepAsync(default);
        Assert.Equal(1, _cp.Certs);
        Assert.Equal(1, _tunnel.Runs);
    }

    private async Task OnlineYoungAsync()
    {
        await _lc.StepAsync(default);
        _cp.State = "linked";
        _cp.Entitled = true;
        _cp.TokenIssuedAt = _now;
        await _lc.StepAsync(default);
        await _tunnel.WaitForRunAsync(1);
    }

    [Fact]
    public async Task YoungTokenIsNotRotated()
    {
        await OnlineYoungAsync();
        _now += TimeSpan.FromDays(29);
        await _lc.StepAsync(default);
        Assert.Equal(0, _cp.Rotations);
    }

    [Fact]
    public async Task TokenOlderThanThirtyDaysIsRotatedSavedAndUsedByTheTunnel()
    {
        await OnlineYoungAsync();
        var old = _cp.Token;
        _now += TimeSpan.FromDays(31);
        await _lc.StepAsync(default);
        Assert.Equal(1, _cp.Rotations);
        Assert.NotEqual(old, _cp.Token);
        Assert.Equal(_cp.Token, _ids.Load()!.Token);
        await _tunnel.WaitForRunAsync(2);
        Assert.Equal(_cp.Token, _tunnel.Targets[^1].Token);
        // the next poll uses the new token and does not rotate again (the server stamps the issue time)
        _cp.TokenIssuedAt = _now;
        await _lc.StepAsync(default);
        Assert.Equal(1, _cp.Rotations);
        Assert.Equal(_cp.Token, _cp.Tokens[^1]);
    }

    [Fact]
    public async Task ForcedRotationHappensAtOnce()
    {
        await OnlineYoungAsync();
        _cp.ForceRotate = true;
        await _lc.StepAsync(default);
        Assert.Equal(1, _cp.Rotations);
        Assert.Equal(_cp.Token, _ids.Load()!.Token);
    }

    [Fact]
    public async Task FailedRotationKeepsTheOldTokenAndRetriesLater()
    {
        await OnlineYoungAsync();
        var old = _cp.Token;
        _cp.ForceRotate = true;
        _cp.FailRotate = new ConnectorHttpException(500, null, null, null, "boom");
        await _lc.StepAsync(default);
        Assert.Equal(old, _ids.Load()!.Token);
        Assert.Equal("online", _board.Current.State);
        // not retried on the very next poll
        _cp.FailRotate = null;
        await _lc.StepAsync(default);
        Assert.Equal(0, _cp.Rotations);
        _now += ConnectorLifecycle.RotateRetry + TimeSpan.FromMinutes(1);
        await _lc.StepAsync(default);
        Assert.Equal(1, _cp.Rotations);
    }

    [Fact]
    public async Task SuspensionIsShownWithItsReason()
    {
        await _lc.StepAsync(default);
        _cp.State = "linked";
        _cp.Entitled = false;
        _cp.Reason = "suspended";
        _cp.Suspension = new SuspensionInfo("account", "abuse", "Your account is suspended after an abuse report.");
        await _lc.StepAsync(default);
        var st = _board.Current;
        Assert.Equal("not-entitled", st.State);
        Assert.Equal("suspended", st.EntitlementReason);
        Assert.Equal("abuse", st.SuspensionReason);
        Assert.Contains("suspended", st.SuspensionMessage);
    }

    [Fact]
    public async Task Unauthorized401ReRegisters()
    {
        await _lc.StepAsync(default);
        _cp.State = "linked";
        _cp.Entitled = true;
        await _lc.StepAsync(default);
        await _tunnel.WaitForRunAsync(1);

        _cp.FailSelf = new ConnectorHttpException(401, "unauthorized", null, null, "401");
        Assert.Equal(TimeSpan.Zero, await _lc.StepAsync(default));
        Assert.Null(_ids.Load());
        await _tunnel.WaitStoppedAsync();

        _cp.FailSelf = null;
        _cp.State = "unlinked";
        _cp.Entitled = false;
        await _lc.StepAsync(default);
        Assert.Equal(2, _cp.Registers);
        Assert.Equal("conn-2", _ids.Load()!.ConnectorId);
        Assert.Equal("unlinked", _board.Current.State);
        Assert.Equal("ABCD-1002", _board.Current.LinkCode);
    }

    [Fact]
    public async Task EntitlementLossStopsTheTunnel()
    {
        await _lc.StepAsync(default);
        _cp.State = "linked";
        _cp.Entitled = true;
        await _lc.StepAsync(default);
        await _tunnel.WaitForRunAsync(1);

        _cp.Entitled = false;
        _cp.Reason = "canceled";
        Assert.Equal(30, Secs(await _lc.StepAsync(default)));
        await _tunnel.WaitStoppedAsync();
        Assert.Equal("not-entitled", _board.Current.State);
        Assert.Equal("canceled", _board.Current.EntitlementReason);
        Assert.False(_board.Current.TunnelOnline);
    }

    [Fact]
    public async Task UnlinkedAgainShowsNewLinkCodeAndStopsTunnel()
    {
        await _lc.StepAsync(default);
        _cp.State = "linked";
        _cp.Entitled = true;
        await _lc.StepAsync(default);
        await _tunnel.WaitForRunAsync(1);

        _cp.State = "unlinked";
        _cp.Entitled = false;
        await _lc.StepAsync(default);
        await _tunnel.WaitStoppedAsync();
        Assert.Equal("unlinked", _board.Current.State);
        Assert.NotNull(_board.Current.LinkCode);
    }

    [Fact]
    public async Task ExpiredLinkCodeIsReplaced()
    {
        await _lc.StepAsync(default);
        Assert.Equal(0, _cp.LinkCodes);
        _now = _now.AddMinutes(20);
        await _lc.StepAsync(default);
        Assert.Equal(1, _cp.LinkCodes);
        Assert.Equal("WXYZ-2001", _board.Current.LinkCode);
    }

    [Fact]
    public async Task PollCadenceAndBackoff()
    {
        // cadence carries up to 20% jitter
        var jittered = new ConnectorLifecycle(_cp, _ids, _certs, _tunnel, () => _settings, new StatusBoard(), NullLogger.Instance, new LifecycleOptions { Now = () => _now, Rand = () => 1.0 });
        Assert.Equal(12, Secs(await jittered.StepAsync(default)));

        // failures back off 5, 10, 20, ... capped at 5 min, and recover on success
        _cp.FailSelf = new ConnectorHttpException(503, "unavailable", null, null, "503");
        var waits = new List<double>();
        for (var i = 0; i < 9; i++) { waits.Add(Secs(await _lc.StepAsync(default))); }
        Assert.Equal(new double[] { 5, 10, 20, 40, 80, 160, 300, 300, 300 }, waits);
        Assert.Contains("503", _board.Current.Error);

        _cp.FailSelf = null;
        Assert.Equal(10, Secs(await _lc.StepAsync(default)));
        Assert.Null(_board.Current.Error);
        _cp.FailSelf = new ConnectorHttpException(503, "unavailable", null, null, "503");
        Assert.Equal(5, Secs(await _lc.StepAsync(default)));
    }

    [Fact]
    public async Task RetryAfterIsHonoured()
    {
        _cp.Fail = new ConnectorHttpException(429, "rate_limited", null, TimeSpan.FromSeconds(120), "429");
        Assert.Equal(120, Secs(await _lc.StepAsync(default)));
    }

    [Fact]
    public async Task RenewalKeepsTheSameSpki()
    {
        await _lc.StepAsync(default);
        _cp.State = "linked";
        _cp.Entitled = true;
        await _lc.StepAsync(default);
        var spki = _certs.SpkiSha256();
        Assert.Equal(1, _cp.Certs);

        // 30 days before the 90-day expiry
        var renewAt = _certs.RenewAt!.Value;
        Assert.InRange((_certs.NotAfter!.Value - renewAt).TotalDays, 29.9, 30.1);

        _now = renewAt.AddMinutes(-1);
        await _lc.StepAsync(default);
        Assert.Equal(1, _cp.Certs);

        _now = renewAt.AddMinutes(1);
        await _lc.StepAsync(default);
        Assert.Equal(2, _cp.Certs);
        Assert.Equal(spki, _certs.SpkiSha256());
        Assert.Equal(spki, _board.Current.Spki);
        // both CSRs were made with the identity key
        var pubs = _cp.Csrs.Select(c => Convert.ToHexString(CertificateRequest.LoadSigningRequestPem(c, HashAlgorithmName.SHA256).PublicKey.EncodedKeyValue.RawData)).Distinct().ToList();
        Assert.Single(pubs);
        Assert.Equal(1, _tunnel.Runs); // the tunnel was not restarted for a renewal
    }

    [Fact]
    public async Task FailedRenewalKeepsServingTheOldCertificate()
    {
        await _lc.StepAsync(default);
        _cp.State = "linked";
        _cp.Entitled = true;
        await _lc.StepAsync(default);
        await _tunnel.WaitForRunAsync(1); // the tunnel starts asynchronously
        _now = _certs.RenewAt!.Value.AddMinutes(1);
        _cp.Fail = null;
        var spki = _certs.SpkiSha256();
        var certsBefore = _cp.Certs;
        // make issuance fail with a server error
        var failing = new FailingCertApi(_cp);
        var lc = new ConnectorLifecycle(failing, _ids, _certs, _tunnel, () => _settings, new StatusBoard(), NullLogger.Instance, new LifecycleOptions { Now = () => _now, Rand = () => 0 });
        await lc.StepAsync(default);
        Assert.Equal(certsBefore, _cp.Certs);
        Assert.Equal(spki, _certs.SpkiSha256());
        Assert.True(_tunnel.Running);
    }

    [Fact]
    public async Task DisabledStopsTunnelAndPolling()
    {
        await _lc.StepAsync(default);
        _cp.State = "linked";
        _cp.Entitled = true;
        await _lc.StepAsync(default);
        await _tunnel.WaitForRunAsync(1);
        var selfs = _cp.Selfs;

        _settings = _settings with { Enabled = false };
        await _lc.StepAsync(default);
        await _tunnel.WaitStoppedAsync();
        Assert.Equal(selfs, _cp.Selfs);
        Assert.Equal("disabled", _board.Current.State);
        Assert.False(_board.Current.Enabled);
        Assert.Equal(_cp.Host, _board.Current.Host); // the status is still shown

        _settings = _settings with { Enabled = true };
        await _lc.StepAsync(default);
        await _tunnel.WaitForRunAsync(2);
    }

    [Fact]
    public async Task InsecureControlPlaneUrlIsRefused()
    {
        _settings = _settings with { Problem = "Control plane URL: must be https" };
        await _lc.StepAsync(default);
        Assert.Equal(0, _cp.Registers);
        Assert.Equal("error", _board.Current.State);
        Assert.Contains("https", _board.Current.Error);
    }

    [Fact]
    public async Task DevOverrideUsesStaticTokenWithoutRegistering()
    {
        _settings = _settings with { DevToken = "dev-token", DevTunnelId = "abcde12345", DevTunnelDomain = "tunnel.localtest" };
        await _lc.StepAsync(default);
        await _tunnel.WaitForRunAsync(1);
        Assert.Equal(0, _cp.Registers);
        Assert.Equal("dev-token", _tunnel.Targets[0].Token);
        Assert.Equal("abcde12345.tunnel.localtest", _tunnel.Targets[0].Host);
        Assert.Equal("dev", _board.Current.Mode);
        Assert.Null(_ids.Load());
    }

    // ---- CTRL ----

    private async Task GoOnlineAsync()
    {
        await _lc.StepAsync(default);
        _cp.State = "linked";
        _cp.Entitled = true;
        await _lc.StepAsync(default);
        await _tunnel.WaitForRunAsync(1);
    }

    [Fact]
    public async Task CtrlEntitlementFalseStopsServingAndShowsReason()
    {
        await GoOnlineAsync();
        _tunnel.Send("{\"type\":\"entitlement\",\"entitled\":false,\"reason\":\"canceled\"}");
        await _tunnel.WaitStoppedAsync();
        Assert.Equal("not-entitled", _board.Current.State);
        Assert.Equal("canceled", _board.Current.EntitlementReason);
        Assert.False(_board.Current.TunnelOnline);
    }

    [Fact]
    public async Task CtrlUnknownTokenDiscardsTheIdentity()
    {
        await GoOnlineAsync();
        _tunnel.Send("{\"type\":\"entitlement\",\"entitled\":false,\"reason\":\"unknown_token\"}");
        await _tunnel.WaitStoppedAsync();
        for (var i = 0; i < 200 && _ids.Load() is not null; i++) { await Task.Delay(10); }
        Assert.Null(_ids.Load());
    }

    [Fact]
    public async Task CtrlQuotaSetsWarningWithoutStopping()
    {
        await GoOnlineAsync();
        _tunnel.Send("{\"type\":\"quota\",\"usedBytes\":2147483648,\"limitBytes\":2147483648}");
        Assert.Contains("2 GiB", _board.Current.QuotaWarning);
        Assert.True(_tunnel.Running);
    }

    [Fact]
    public async Task CtrlGoawayReconnects()
    {
        await GoOnlineAsync();
        _tunnel.Send("{\"type\":\"goaway\"}");
        await _tunnel.WaitForRunAsync(2);
        Assert.Equal(2, _tunnel.Runs);
    }

    [Fact]
    public async Task CtrlBoundUpdatesStatusAndWakesPolling()
    {
        await GoOnlineAsync();
        _tunnel.Send("{\"type\":\"bound\",\"host\":\"abcde12345.tunnel.example.test\",\"entitled\":true,\"until\":\"2027-01-01T00:00:00Z\"}");
        Assert.Equal("2027-01-01T00:00:00Z", _board.Current.Until);
        Assert.True(_board.Current.Entitled);
    }

    [Fact]
    public void CtrlGarbageIsIgnored()
    {
        _lc.HandleCtrl(Encoding.UTF8.GetBytes("not json"));
        _lc.HandleCtrl(Encoding.UTF8.GetBytes("{\"type\":\"future-thing\"}"));
    }

    private sealed class FailingCertApi : IConnectorApi
    {
        private readonly IConnectorApi _inner;

        public FailingCertApi(IConnectorApi inner) => _inner = inner;

        public Task<RegisterResult> RegisterAsync(string b, string? p, string? j, CancellationToken ct) => _inner.RegisterAsync(b, p, j, ct);

        public Task<LinkCodeResult> NewLinkCodeAsync(string b, string t, CancellationToken ct) => _inner.NewLinkCodeAsync(b, t, ct);

        public Task<SelfResult> SelfAsync(string b, string t, string? p, string? j, CancellationToken ct) => _inner.SelfAsync(b, t, p, j, ct);

        public Task<RotateResult> RotateTokenAsync(string b, string t, CancellationToken ct) => _inner.RotateTokenAsync(b, t, ct);

        public Task<ClaimResult> ClaimAsync(string b, string t, string o, CancellationToken ct) => _inner.ClaimAsync(b, t, o, ct);

        public Task<string> CertificateAsync(string b, string c, string t, string csr, CancellationToken ct) =>
            throw new ConnectorHttpException(503, "unavailable", null, null, "503");
    }
}

public sealed class ConnectorStoreAndRulesTests
{
    [Fact]
    public void TokenFileIsOwnerOnlyAndNeverInToString()
    {
        var dir = Path.Combine(Path.GetTempPath(), "relay-ids-" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new ConnectorIdentityStore(dir);
            var id = new ConnectorIdentity { ConnectorId = "c1", TunnelId = "t1", Token = "super-secret-token" };
            store.Save(id);
            store.Save(id with { LinkCode = "ABCD-1234" }); // overwrite keeps the mode too
            Assert.DoesNotContain("super-secret-token", id.ToString());
            Assert.Equal("super-secret-token", store.Load()!.Token);
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(store.FilePath));
            }

            Assert.Empty(Directory.GetFiles(dir, "*.tmp"));
            store.Clear();
            Assert.Null(store.Load());
        }
        finally
        {
            try { Directory.Delete(dir, true); } catch (IOException) { }
        }
    }

    [Theory]
    [InlineData("https://relay.statocyst.app", true)]
    [InlineData("http://relay.statocyst.app", false)]
    [InlineData("http://localhost:8080", true)]
    [InlineData("http://127.0.0.1:8080", true)]
    [InlineData("http://api.localtest", true)]
    [InlineData("ftp://x", false)]
    [InlineData("not a url", false)]
    public void BaseUrlRules(string url, bool ok) => Assert.Equal(ok, UrlRules.ValidateBaseUrl(url, out _));

    [Theory]
    [InlineData("wss://relay.statocyst.app/v1/tunnel", true)]
    [InlineData("ws://relay.statocyst.app/v1/tunnel", false)]
    [InlineData("ws://localhost:7443/v1/tunnel", true)]
    public void BrokerUrlRules(string url, bool ok) => Assert.Equal(ok, UrlRules.ValidateBrokerUrl(url, out _));

    [Fact]
    public void EmptyConfigurationDefaultsToTheProductionRelay()
    {
        var c = new PluginConfiguration();
        Assert.Equal("tunnel.relay.statocyst.app", c.TunnelDomain);
        var s = RelaySettings.From(c, _ => null);
        Assert.Equal("https://relay.statocyst.app", s.ControlPlaneUrl);
        Assert.Equal("wss://relay.statocyst.app/v1/tunnel", s.BrokerUrl);
        Assert.Equal("https://relay.statocyst.app", s.DashboardUrl);
        Assert.Equal("tunnel.relay.statocyst.app", s.DevTunnelDomain);
        Assert.Null(s.Problem);

        // a dev override with an explicit domain still wins
        var dev = RelaySettings.From(new PluginConfiguration { ControlPlaneUrl = "http://localhost:8080", TunnelDomain = "tunnel.localtest" }, _ => null);
        Assert.Equal("http://localhost:8080", dev.ControlPlaneUrl);
        Assert.Equal("tunnel.localtest", dev.DevTunnelDomain);
    }

    [Fact]
    public void DefaultsDeriveFromTheDomainAndEnvOverridesWin()
    {
        var s = RelaySettings.From(new PluginConfiguration { RelayDomain = "example.org" }, _ => null);
        Assert.Equal("https://example.org", s.ControlPlaneUrl);
        Assert.Equal("wss://example.org/v1/tunnel", s.BrokerUrl);
        Assert.Equal("https://example.org", s.DashboardUrl);
        Assert.False(s.IsDev);
        Assert.Null(s.Problem);

        var dev = RelaySettings.From(new PluginConfiguration { RelayDomain = "example.org" }, k => k switch
        {
            "STATOCYST_RELAY_DEV_TOKEN" => "t",
            "STATOCYST_RELAY_DEV_TUNNEL_ID" => "abc",
            _ => null,
        });
        Assert.True(dev.IsDev);

        var bad = RelaySettings.From(new PluginConfiguration { ControlPlaneUrl = "http://evil.example.com" }, _ => null);
        Assert.NotNull(bad.Problem);
    }
}
