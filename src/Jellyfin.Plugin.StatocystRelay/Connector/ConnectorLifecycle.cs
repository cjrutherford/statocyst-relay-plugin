using System.Globalization;
using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.StatocystRelay.Connector;

/// <summary>What the tunnel needs to connect.</summary>
/// <param name="BrokerUrl">wss URL.</param>
/// <param name="Token">Connector token (secret).</param>
/// <param name="Host">Hostname the certificate covers.</param>
/// <param name="ExtraRootsFile">Optional extra trusted roots.</param>
public sealed record TunnelTarget(string BrokerUrl, string Token, string Host, string? ExtraRootsFile);

/// <summary>Runs one tunnel connection until it closes (self-test, dial, HELLO, serve streams).</summary>
public interface ITunnelRunner
{
    /// <summary>Connects and serves; returns or throws when the connection ends.</summary>
    /// <param name="target">Where and how to connect.</param>
    /// <param name="connected">Called once the HELLO was sent.</param>
    /// <param name="ctrl">Called with each CTRL JSON payload from the broker.</param>
    /// <param name="ct">Cancelled to stop serving.</param>
    /// <returns>A task that ends with the connection.</returns>
    Task RunAsync(TunnelTarget target, Action connected, Action<byte[]> ctrl, CancellationToken ct);
}

/// <summary>Clock, delay and randomness seams plus version strings.</summary>
public sealed class LifecycleOptions
{
    public Func<DateTimeOffset> Now { get; init; } = () => DateTimeOffset.UtcNow;

    public Func<TimeSpan, CancellationToken, Task> Delay { get; init; } = Task.Delay;

    /// <summary>Gets a source of numbers in [0,1) used for jitter.</summary>
    public Func<double> Rand { get; init; } = Random.Shared.NextDouble;

    public string? PluginVersion { get; init; }

    public string? JellyfinVersion { get; init; }
}

/// <summary>
/// The connector lifecycle: register, poll <c>self</c>, get the certificate, run the tunnel and react to CTRL messages.
/// One <see cref="StepAsync"/> is one decision pass and returns how long to wait before the next one.
/// </summary>
public sealed class ConnectorLifecycle
{
    public static readonly TimeSpan PollUnlinked = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan PollNotEntitled = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan PollEntitled = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan MaxBackoff = TimeSpan.FromMinutes(5);

    /// <summary>Gets how old the connector token may get before the plugin rotates it.</summary>
    public static readonly TimeSpan TokenMaxAge = TimeSpan.FromDays(30);

    /// <summary>Gets how long to wait before trying a failed rotation again.</summary>
    public static readonly TimeSpan RotateRetry = TimeSpan.FromMinutes(30);

    private readonly IConnectorApi _api;
    private readonly ConnectorIdentityStore _ids;
    private readonly CertStore _certs;
    private readonly ITunnelRunner _runner;
    private readonly Func<RelaySettings> _settings;
    private readonly StatusBoard _board;
    private readonly ILogger _log;
    private readonly LifecycleOptions _o;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly object _tunnelGate = new();

    private ConnectorIdentity? _identity;
    private bool _loaded;
    private int _failures;
    private string? _pollError, _certError, _tunnelError;
    private TaskCompletionSource _wake = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private bool _wakePending;
    private DateTimeOffset _rotateRetryAt;

    private TunnelTarget? _target;
    private CancellationTokenSource? _tunnelCts;
    private CancellationTokenSource? _connCts;
    private Task _tunnelTask = Task.CompletedTask;

    /// <summary>Initializes a new instance of the <see cref="ConnectorLifecycle"/> class.</summary>
    public ConnectorLifecycle(IConnectorApi api, ConnectorIdentityStore ids, CertStore certs, ITunnelRunner runner, Func<RelaySettings> settings, StatusBoard board, ILogger log, LifecycleOptions? options = null)
    {
        _api = api;
        _ids = ids;
        _certs = certs;
        _runner = runner;
        _settings = settings;
        _board = board;
        _log = log;
        _o = options ?? new LifecycleOptions();
    }

    /// <summary>Gets a value indicating whether a tunnel supervisor is currently active.</summary>
    public bool TunnelActive
    {
        get { lock (_tunnelGate) { return _tunnelCts is not null; } }
    }

    /// <summary>Interrupts the current wait so the next pass runs now.</summary>
    public void Wake()
    {
        _wakePending = true;
        _wake.TrySetResult();
    }

    /// <summary>Runs passes until cancelled.</summary>
    /// <param name="ct">Stop token.</param>
    /// <returns>A task that completes on shutdown.</returns>
    public async Task RunAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                TimeSpan wait;
                try
                {
                    wait = await StepAsync(ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _log.LogWarning("connector pass failed: {Message}", ex.Message);
                    _pollError = ex.Message;
                    PublishErrors();
                    wait = NextBackoff();
                }

                await WaitAsync(wait, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            await StopTunnelAsync().ConfigureAwait(false);
        }
    }

    private async Task WaitAsync(TimeSpan wait, CancellationToken ct)
    {
        if (_wakePending)
        {
            _wakePending = false;
            _wake = new(TaskCreationOptions.RunContinuationsAsynchronously);
            return;
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var sleep = _o.Delay(wait, cts.Token);
        await Task.WhenAny(sleep, _wake.Task).ConfigureAwait(false);
        cts.Cancel();
        _wakePending = false;
        _wake = new(TaskCreationOptions.RunContinuationsAsynchronously);
        ct.ThrowIfCancellationRequested();
    }

    private TimeSpan Jitter(TimeSpan t) => TimeSpan.FromSeconds(t.TotalSeconds * (1 + (0.2 * _o.Rand())));

    private TimeSpan NextBackoff()
    {
        _failures = Math.Min(_failures + 1, 16);
        var s = Math.Min(5 * Math.Pow(2, _failures - 1), MaxBackoff.TotalSeconds);
        return TimeSpan.FromSeconds(s * (1 + (0.2 * _o.Rand())));
    }

    private void PublishErrors()
    {
        var e = _tunnelError ?? _certError ?? _pollError;
        var at = e is null ? null : _o.Now().ToString("O", CultureInfo.InvariantCulture);
        _board.Update(d => d with { Error = e, ErrorAt = e is null ? null : d.Error == e ? d.ErrorAt ?? at : at });
    }

    /// <summary>One decision pass.</summary>
    /// <param name="ct">Cancellation.</param>
    /// <returns>How long to wait before the next pass.</returns>
    public async Task<TimeSpan> StepAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await StepCoreAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<TimeSpan> StepCoreAsync(CancellationToken ct)
    {
        var s = _settings();
        _board.Update(d => d with
        {
            Enabled = s.Enabled,
            Mode = s.IsDev ? "dev" : "relay",
            DashboardUrl = s.DashboardUrl,
            BillingUrl = s.DashboardUrl + "/billing",
            PluginVersion = _o.PluginVersion,
        });

        if (!s.Enabled)
        {
            await StopTunnelAsync().ConfigureAwait(false);
            _board.Update(d => d with { State = "disabled", TunnelOnline = false });
            return TimeSpan.FromSeconds(5);
        }

        if (s.Problem is not null)
        {
            await StopTunnelAsync().ConfigureAwait(false);
            _pollError = s.Problem;
            PublishErrors();
            _board.Update(d => d with { State = "error", TunnelOnline = false });
            return TimeSpan.FromSeconds(30);
        }

        return s.IsDev ? await DevStepAsync(s, ct).ConfigureAwait(false) : await RelayStepAsync(s, ct).ConfigureAwait(false);
    }

    // ---- dev override: static token and tunnel id, always entitled; certificate from the control plane (if set) or self-signed.
    private async Task<TimeSpan> DevStepAsync(RelaySettings s, CancellationToken ct)
    {
        var host = $"{s.DevTunnelId}.{s.DevTunnelDomain}";
        _board.Update(d => d with { Host = host, Linked = true, Entitled = true, EntitlementReason = "dev", LinkCode = null });
        if (string.IsNullOrEmpty(s.DevControlPlane))
        {
            _certs.InstallSelfSigned(host);
            PublishCert();
        }
        else if (!await EnsureCertificateAsync(s.DevControlPlane, s.DevTunnelId!, s.DevToken!, host, ct).ConfigureAwait(false))
        {
            return CertRetry();
        }

        EnsureTunnel(new TunnelTarget(s.BrokerUrl, s.DevToken!, host, s.ExtraRootsFile));
        return PollEntitled;
    }

    private async Task<TimeSpan> RelayStepAsync(RelaySettings s, CancellationToken ct)
    {
        if (!_loaded)
        {
            _identity = _ids.Load();
            _loaded = true;
        }

        if (_identity is null)
        {
            try
            {
                _board.Update(d => d with { State = "registering" });
                var r = await _api.RegisterAsync(s.ControlPlaneUrl, _o.PluginVersion, _o.JellyfinVersion, ct).ConfigureAwait(false);
                _identity = new ConnectorIdentity { ConnectorId = r.ConnectorId, TunnelId = r.TunnelId, Token = r.ConnectorToken, LinkCode = r.LinkCode, LinkCodeExpiresAt = r.LinkCodeExpiresAt };
                _ids.Save(_identity);
                _log.LogInformation("registered as connector {Id} (tunnel {Tunnel})", r.ConnectorId, r.TunnelId);
            }
            catch (ConnectorHttpException e)
            {
                return Failed(e);
            }
        }

        var id = _identity;
        SelfResult self;
        try
        {
            self = await _api.SelfAsync(s.ControlPlaneUrl, id.Token, _o.PluginVersion, _o.JellyfinVersion, ct).ConfigureAwait(false);
        }
        catch (ConnectorHttpException e) when (e.Status == 401)
        {
            _log.LogInformation("control plane no longer knows this connector (401); registering again");
            await DiscardIdentityAsync().ConfigureAwait(false);
            return TimeSpan.Zero;
        }
        catch (ConnectorHttpException e)
        {
            return Failed(e);
        }

        _failures = 0;
        _pollError = null;

        if (!self.Linked)
        {
            await StopTunnelAsync().ConfigureAwait(false);
            var now = _o.Now();
            if (string.IsNullOrEmpty(id.LinkCode) || self.LinkCodeExpiresAt is null || (id.LinkCodeExpiresAt ?? DateTimeOffset.MinValue) <= now)
            {
                try
                {
                    var lc = await _api.NewLinkCodeAsync(s.ControlPlaneUrl, id.Token, ct).ConfigureAwait(false);
                    id = _identity = id with { LinkCode = lc.LinkCode, LinkCodeExpiresAt = lc.LinkCodeExpiresAt };
                    _ids.Save(id);
                }
                catch (ConnectorHttpException e) when (e.Status != 401 && e.Status != 409)
                {
                    return Failed(e);
                }
                catch (ConnectorHttpException e) when (e.Status == 401)
                {
                    await DiscardIdentityAsync().ConfigureAwait(false);
                    return TimeSpan.Zero;
                }
                catch (ConnectorHttpException)
                {
                    return TimeSpan.Zero; // 409 already_linked: the next self shows it
                }
            }
            else if (self.LinkCodeExpiresAt is { } exp && exp != id.LinkCodeExpiresAt)
            {
                id = _identity = id with { LinkCodeExpiresAt = exp };
                _ids.Save(id);
            }

            _certError = _tunnelError = null;
            PublishErrors();
            _board.Update(d => d with
            {
                State = "unlinked",
                Linked = false,
                Entitled = false,
                EntitlementReason = "unlinked",
                Until = null,
                Host = null,
                AccountEmail = null,
                TunnelOnline = false,
                LinkCode = id.LinkCode,
                LinkCodeExpiresAt = id.LinkCodeExpiresAt?.ToString("O", CultureInfo.InvariantCulture),
                QuotaWarning = null,
            });
            return Jitter(PollUnlinked);
        }

        if (id.LinkCode is not null)
        {
            id = _identity = id with { LinkCode = null, LinkCodeExpiresAt = null };
            _ids.Save(id);
        }

        id = await MaybeRotateTokenAsync(s, id, self, ct).ConfigureAwait(false);

        var host = self.Hostname ?? $"{id.TunnelId}.tunnel";
        var monthly = self.Limits?.MonthlyBytes ?? 0;
        _board.Update(d => d with
        {
            Linked = true,
            Entitled = self.Entitled,
            EntitlementReason = self.Reason,
            SuspensionMessage = self.Suspension?.Message,
            SuspensionReason = self.Suspension?.Reason,
            Until = self.Until?.ToString("O", CultureInfo.InvariantCulture),
            AccountEmail = self.AccountEmail,
            Host = host,
            LinkCode = null,
            LinkCodeExpiresAt = null,
            UsageMonth = self.Usage?.Month,
            BytesIn = self.Usage?.BytesIn ?? 0,
            BytesOut = self.Usage?.BytesOut ?? 0,
            MonthlyBytesLimit = monthly,
            QuotaWarning = monthly > 0 && (self.Usage?.BytesIn ?? 0) + (self.Usage?.BytesOut ?? 0) < monthly ? null : d.QuotaWarning,
        });

        if (!self.Entitled)
        {
            await StopTunnelAsync().ConfigureAwait(false);
            _certError = _tunnelError = null;
            PublishErrors();
            _board.Update(d => d with { State = "not-entitled", TunnelOnline = false });
            return Jitter(PollNotEntitled);
        }

        try
        {
            if (!await EnsureCertificateAsync(s.ControlPlaneUrl, id.ConnectorId, id.Token, host, ct).ConfigureAwait(false))
            {
                return CertRetry();
            }
        }
        catch (ConnectorHttpException e) when (e.Status == 401)
        {
            await DiscardIdentityAsync().ConfigureAwait(false);
            return TimeSpan.Zero;
        }
        catch (ConnectorHttpException e) when (e.Status == 403 && e.Error is "not_entitled" or "unlinked")
        {
            await StopTunnelAsync().ConfigureAwait(false);
            _board.Update(d => d with { State = e.Error == "unlinked" ? "unlinked" : "not-entitled", Entitled = false, TunnelOnline = false });
            return Jitter(PollNotEntitled);
        }

        EnsureTunnel(new TunnelTarget(s.BrokerUrl, id.Token, host, s.ExtraRootsFile));
        return Jitter(PollEntitled);
    }

    /// <summary>
    /// Rotates the connector token every 30 days, and at once when an operator forced it. The new token is saved
    /// before anything uses it (a crash in between leaves the old one, which still works for the grace period).
    /// A failed rotation is logged and retried later; it never stops the relay.
    /// </summary>
    private async Task<ConnectorIdentity> MaybeRotateTokenAsync(RelaySettings s, ConnectorIdentity id, SelfResult self, CancellationToken ct)
    {
        var now = _o.Now();
        var due = self.RotateToken || (self.TokenIssuedAt is { } at && now - at >= TokenMaxAge);
        if (!due || now < _rotateRetryAt)
        {
            return id;
        }

        try
        {
            var r = await _api.RotateTokenAsync(s.ControlPlaneUrl, id.Token, ct).ConfigureAwait(false);
            if (string.IsNullOrEmpty(r.ConnectorToken))
            {
                throw new ConnectorHttpException(200, null, null, null, "no token in rotate response");
            }

            id = _identity = id with { Token = r.ConnectorToken };
            _ids.Save(id);
            _rotateRetryAt = default;
            _log.LogInformation("connector token rotated");
        }
        catch (ConnectorHttpException e)
        {
            _rotateRetryAt = now + (e.RetryAfter is { } ra && ra > RotateRetry ? ra : RotateRetry);
            _log.LogWarning("connector token rotation failed ({Status} {Error}); will retry", e.Status, e.Error);
        }

        return id;
    }

    private TimeSpan Failed(ConnectorHttpException e)
    {
        _pollError = e.Message;
        PublishErrors();
        var wait = NextBackoff();
        if (e.RetryAfter is { } ra && ra > wait)
        {
            wait = ra;
        }

        _board.Update(d => d with { State = d.State is "online" or "unlinked" or "not-entitled" ? d.State : "error" });
        return wait;
    }

    private TimeSpan CertRetry() => TimeSpan.FromSeconds(60);

    private async Task DiscardIdentityAsync()
    {
        await StopTunnelAsync().ConfigureAwait(false);
        _ids.Clear();
        _identity = null;
        _failures = 0;
        _certError = _tunnelError = _pollError = null;
        _board.Update(d => d with
        {
            State = "registering",
            Linked = false,
            Entitled = false,
            EntitlementReason = null,
            Until = null,
            Host = null,
            AccountEmail = null,
            LinkCode = null,
            LinkCodeExpiresAt = null,
            TunnelOnline = false,
            QuotaWarning = null,
            Error = null,
            ErrorAt = null,
        });
    }

    // ---- certificate ----------------------------------------------------------------------------------------------

    private bool CertUsable(string host)
    {
        var na = _certs.NotAfter;
        return _certs.Context is not null && na is not null && na > _o.Now().AddMinutes(1) && string.Equals(_certs.DnsName, host, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Gets a usable certificate for <paramref name="host"/>, renewing when due. True when the tunnel may serve.</summary>
    private async Task<bool> EnsureCertificateAsync(string baseUrl, string connectorId, string token, string host, CancellationToken ct)
    {
        var due = !CertUsable(host) || (_certs.RenewAt is { } r && r <= _o.Now());
        if (!due)
        {
            _certError = null;
            PublishCert();
            return true;
        }

        try
        {
            if (!CertUsable(host))
            {
                _board.Update(d => d with { State = "requesting-certificate" });
            }

            var csr = _certs.CreateCsrPem(host); // identity key: the SPKI (the apps' pin) never changes
            var chain = await _api.CertificateAsync(baseUrl, connectorId, token, csr, ct).ConfigureAwait(false);
            _certs.Install(chain);
            _log.LogInformation("installed certificate for {Host}, valid until {NotAfter}, renew at {RenewAt}, spki {Spki}", host, _certs.NotAfter, _certs.RenewAt, _certs.SpkiSha256());
            _certError = null;
            _board.Update(d => d with { CertificatesIssued = d.CertificatesIssued + 1, LastCertificateAt = _o.Now().ToString("O", CultureInfo.InvariantCulture) });
            PublishCert();
            PublishErrors();
            return true;
        }
        catch (ConnectorHttpException e) when (e.Status is 401 or 403)
        {
            throw;
        }
        catch (Exception e) when (e is ConnectorHttpException or System.Security.Cryptography.CryptographicException)
        {
            _certError = "certificate: " + e.Message;
            _log.LogWarning("certificate request failed: {Message}", e.Message);
            PublishErrors();
            return CertUsable(host); // a renewal that failed keeps serving the old certificate
        }
    }

    private void PublishCert() => _board.Update(d => d with
    {
        CertNotAfter = _certs.NotAfter?.ToString("O", CultureInfo.InvariantCulture),
        CertRenewAt = _certs.RenewAt?.ToString("O", CultureInfo.InvariantCulture),
        Spki = _certs.SpkiSha256(),
    });

    // ---- link code (UI button) --------------------------------------------------------------------------------------

    /// <summary>Replaces the link code now (the "New link code" button).</summary>
    /// <param name="ct">Cancellation.</param>
    /// <returns>The new code and its expiry.</returns>
    public async Task<LinkCodeResult> RotateLinkCodeAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var id = _identity ?? _ids.Load() ?? throw new InvalidOperationException("not registered yet");
            var s = _settings();
            var lc = await _api.NewLinkCodeAsync(s.ControlPlaneUrl, id.Token, ct).ConfigureAwait(false);
            _identity = id with { LinkCode = lc.LinkCode, LinkCodeExpiresAt = lc.LinkCodeExpiresAt };
            _ids.Save(_identity);
            _board.Update(d => d with { LinkCode = lc.LinkCode, LinkCodeExpiresAt = lc.LinkCodeExpiresAt?.ToString("O", CultureInfo.InvariantCulture) });
            return lc;
        }
        finally
        {
            _gate.Release();
        }
    }

    // ---- account claim (sign in with statocyst.app) -------------------------------------------------------------------

    /// <summary>Links this connector to the OT account that owns <paramref name="otAccessToken"/> (the token is sent once, only to the control plane).</summary>
    /// <param name="otAccessToken">A verified OT access token.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>The claim result.</returns>
    public async Task<ClaimResult> ClaimAsync(string otAccessToken, CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var id = _identity ?? _ids.Load() ?? throw new InvalidOperationException("not registered yet");
            var r = await _api.ClaimAsync(_settings().ControlPlaneUrl, id.Token, otAccessToken, ct).ConfigureAwait(false);
            if (!r.AccountLinked || !string.Equals(r.ConnectorId, id.TunnelId, StringComparison.Ordinal))
            {
                throw new ConnectorHttpException(200, "claim_mismatch", null, null, "the control plane linked a different connector");
            }

            return r;
        }
        finally
        {
            _gate.Release();
            Wake();
        }
    }

    // ---- tunnel -----------------------------------------------------------------------------------------------------

    private void EnsureTunnel(TunnelTarget target)
    {
        Task? old = null;
        lock (_tunnelGate)
        {
            if (_tunnelCts is not null && _target == target)
            {
                return;
            }

            if (_tunnelCts is not null)
            {
                _tunnelCts.Cancel();
                old = _tunnelTask;
            }

            var cts = new CancellationTokenSource();
            _tunnelCts = cts;
            _target = target;
            _tunnelTask = Task.Run(async () =>
            {
                if (old is not null)
                {
                    await old.ConfigureAwait(false);
                }

                await SuperviseAsync(target, cts).ConfigureAwait(false);
            });
        }
    }

    /// <summary>Stops the tunnel and waits for it to end.</summary>
    /// <returns>A task.</returns>
    public async Task StopTunnelAsync()
    {
        Task t;
        lock (_tunnelGate)
        {
            if (_tunnelCts is null)
            {
                return;
            }

            _tunnelCts.Cancel();
            _tunnelCts = null;
            _target = null;
            t = _tunnelTask;
        }

        try
        {
            await t.WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        }
        catch (Exception)
        {
        }

        _board.Update(d => d with { TunnelOnline = false });
    }

    private async Task SuperviseAsync(TunnelTarget target, CancellationTokenSource owner)
    {
        var ct = owner.Token;
        var backoff = 1.0;
        while (!ct.IsCancellationRequested)
        {
            using var conn = CancellationTokenSource.CreateLinkedTokenSource(ct);
            lock (_tunnelGate)
            {
                _connCts = conn;
            }

            _board.Update(d => d with { State = d.State == "self-test-failed" ? d.State : "connecting" });
            try
            {
                await _runner.RunAsync(target, () =>
                {
                    backoff = 1;
                    _tunnelError = null;
                    PublishErrors();
                    _board.Update(d => d with { State = "online", TunnelOnline = true, Entitled = true });
                }, HandleCtrl, conn.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (conn.IsCancellationRequested)
            {
            }
            catch (Exception ex)
            {
                _log.LogWarning("relay tunnel failed: {Message}", ex.Message);
                _tunnelError = ex.Message;
                PublishErrors();
                _board.Update(d => d with { State = d.State == "self-test-failed" ? d.State : "error", TunnelOnline = false });
            }

            _board.Update(d => d with { TunnelOnline = false });
            if (ct.IsCancellationRequested)
            {
                return;
            }

            _board.Update(d => d with { State = d.State is "error" or "self-test-failed" ? d.State : "reconnecting" });
            var wait = TimeSpan.FromSeconds(backoff * (1 + (0.5 * _o.Rand())));
            backoff = Math.Min(backoff * 2, 30);
            try
            {
                await _o.Delay(wait, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    // ---- CTRL -------------------------------------------------------------------------------------------------------

    /// <summary>Handles one CTRL message from the broker (bound, entitlement, quota, goaway).</summary>
    /// <param name="payload">JSON.</param>
    public void HandleCtrl(byte[] payload)
    {
        try
        {
            using var doc = JsonDocument.Parse(payload);
            var root = doc.RootElement;
            var type = root.TryGetProperty("type", out var t) ? t.GetString() : null;
            string? Str(string n) => root.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            bool? Bool(string n) => root.TryGetProperty(n, out var v) && v.ValueKind is JsonValueKind.True or JsonValueKind.False ? v.GetBoolean() : null;
            long Num(string n) => root.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetInt64() : 0;

            switch (type)
            {
                case "bound":
                    _board.Update(d => d with { Host = Str("host") ?? d.Host, Until = Str("until") ?? d.Until, Entitled = Bool("entitled") ?? d.Entitled, Linked = true });
                    Wake(); // refresh self (usage, email, limits)
                    break;
                case "entitlement":
                    if (Bool("entitled") == false)
                    {
                        var reason = Str("reason") ?? "inactive";
                        _log.LogInformation("broker: entitlement lost ({Reason}); stopping the tunnel", reason);
                        _board.Update(d => d with { State = "not-entitled", Entitled = false, EntitlementReason = reason, TunnelOnline = false, Until = null });
                        _ = StopTunnelAsync();
                        if (reason == "unknown_token")
                        {
                            _ = Task.Run(async () =>
                            {
                                await _gate.WaitAsync().ConfigureAwait(false);
                                try
                                {
                                    await DiscardIdentityAsync().ConfigureAwait(false);
                                }
                                finally
                                {
                                    _gate.Release();
                                }

                                Wake();
                            });
                        }
                        else
                        {
                            Wake(); // the pass after this one polls self at the not-entitled cadence
                        }
                    }
                    else
                    {
                        _board.Update(d => d with { Entitled = true, Until = Str("until") ?? d.Until });
                    }

                    break;
                case "quota":
                    var used = Num("usedBytes");
                    var limit = Num("limitBytes");
                    _board.Update(d => d with { QuotaWarning = $"Monthly transfer limit reached ({Gib(used)} of {Gib(limit)}). New connections are refused until next month." });
                    break;
                case "goaway":
                    lock (_tunnelGate)
                    {
                        _connCts?.Cancel(); // the supervisor reconnects with jittered backoff (1 s to 30 s)
                    }

                    break;
            }
        }
        catch (JsonException)
        {
            _log.LogDebug("ignored a malformed CTRL message");
        }
    }

    private static string Gib(long b) => (b / 1073741824.0).ToString("0.#", CultureInfo.InvariantCulture) + " GiB";
}
