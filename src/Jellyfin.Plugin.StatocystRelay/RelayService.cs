using System.Net.Security;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Jellyfin.Plugin.StatocystRelay.Devices;
using Jellyfin.Plugin.StatocystRelay.Http;
using Jellyfin.Plugin.StatocystRelay.Pairing;
using Jellyfin.Plugin.StatocystRelay.Tunnel;
using WebSocketStream = Jellyfin.Plugin.StatocystRelay.Tunnel.WebSocketStream;
using MediaBrowser.Common.Configuration;
using MediaBrowser.Common.Net;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.StatocystRelay;

/// <summary>Dials the broker, accepts OPEN streams, terminates TLS and forwards HTTP to Jellyfin.</summary>
public sealed class RelayService : BackgroundService
{
    private readonly ILogger<RelayService> _log;
    private readonly IApplicationPaths _paths;
    private readonly IConfigurationManager _config;
    private readonly RelayServices _svc;

    /// <summary>Initializes a new instance of the <see cref="RelayService"/> class.</summary>
    /// <param name="log">Logger.</param>
    /// <param name="paths">Application paths.</param>
    /// <param name="config">Jellyfin configuration manager.</param>
    /// <param name="svc">Persistent security state.</param>
    public RelayService(ILogger<RelayService> log, IApplicationPaths paths, IConfigurationManager config, RelayServices svc)
    {
        _log = log;
        _paths = paths;
        _config = config;
        _svc = svc;
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var delay = TimeSpan.FromSeconds(1);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RunOnceAsync(stoppingToken).ConfigureAwait(false);
                delay = TimeSpan.FromSeconds(1);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                _log.LogWarning("relay tunnel failed: {Message}", ex.Message);
                RelayStatus.Update(d => d with { State = d.State == "self-test-failed" ? d.State : "error", Error = d.State == "self-test-failed" ? d.Error : ex.Message });
            }

            try
            {
                await Task.Delay(delay, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            delay = TimeSpan.FromSeconds(Math.Min(delay.TotalSeconds * 2, 15));
        }
    }

    private async Task RunOnceAsync(CancellationToken ct)
    {
        var cfg = Plugin.Instance?.Configuration ?? new Configuration.PluginConfiguration();
        var host = $"{cfg.TunnelId}.{cfg.TunnelDomain}";
        RelayStatus.Update(d => d with { Host = host });
        var upstream = new Uri(cfg.JellyfinUrl);
        var forwarder = new HttpForwarder(upstream, _log) { SecretHeader = cfg.UseSecretHeader ? RelaySecret.Value : null };

        if (cfg.ConfigureKnownProxies)
        {
            AddKnownProxy(System.Net.IPAddress.Loopback.ToString());
        }

        // 1. Refuse to open the tunnel unless Jellyfin classifies relayed clients as remote.
        if (cfg.SelfTestEnabled)
        {
            await SelfTestOrThrowAsync(forwarder, ct).ConfigureAwait(false);
        }

        // 2. Certificate: identity key + control-plane issued chain (or a dev self-signed cert without a control plane).
        var store = _svc.Store;
        if (string.IsNullOrEmpty(cfg.ControlPlaneUrl))
        {
            store.InstallSelfSigned(host);
        }
        else
        {
            if (store.Context is null || store.NotAfter <= DateTimeOffset.UtcNow.AddMinutes(1))
            {
                await IssueAsync(cfg, store, host, ct).ConfigureAwait(false);
            }

            _renewal ??= Task.Run(() => RenewLoopAsync(store, ct), CancellationToken.None);
        }

        PublishCert(store);

        // 3. Tunnel.
        using var ws = new ClientWebSocket();
        ws.Options.RemoteCertificateValidationCallback = TrustValidator.Create(cfg.ExtraTrustedRootsFile);
        await ws.ConnectAsync(new Uri(cfg.BrokerUrl), ct).ConfigureAwait(false);
        var mux = new TunnelMux(new WebSocketStream(ws));
        mux.OnCtrl = p => _log.LogInformation("broker ctrl: {Ctrl}", Encoding.UTF8.GetString(p));
        mux.OnStream = s => HandleStreamAsync(s, store, forwarder, ct);
        var hello = JsonSerializer.SerializeToUtf8Bytes(new
        {
            v = 1,
            token = cfg.ConnectorToken,
            plugin = typeof(RelayService).Assembly.GetName().Version?.ToString(),
            jellyfin = "unknown",
        });
        await mux.SendHelloAsync(hello).ConfigureAwait(false);
        _log.LogInformation("relay tunnel connected to {Url} as {Host}", cfg.BrokerUrl, host);
        RelayStatus.Update(d => d with { State = "connected", Error = null });
        await mux.RunAsync(ct).ConfigureAwait(false);
        _log.LogInformation("relay tunnel closed");
        RelayStatus.Update(d => d with { State = "reconnecting" });
    }

    private Task? _renewal;

    private async Task SelfTestOrThrowAsync(HttpForwarder forwarder, CancellationToken ct)
    {
        (RelaySelfTest.Outcome Outcome, string Detail) r = default;
        // Jellyfin's HTTP server may still be starting: wait for it, but a wrong answer is final for this attempt.
        for (int i = 0; i < 60; i++)
        {
            r = await RelaySelfTest.RunAsync(forwarder, ct).ConfigureAwait(false);
            if (r.Outcome != RelaySelfTest.Outcome.Unreachable)
            {
                break;
            }

            RelayStatus.Update(d => d with { State = "waiting-for-jellyfin", SelfTest = r.Detail });
            await Task.Delay(1000, ct).ConfigureAwait(false);
        }

        if (r.Outcome is RelaySelfTest.Outcome.Pass or RelaySelfTest.Outcome.PassRemoteBlocked)
        {
            _log.LogInformation("relay self-test passed: {Detail}", r.Detail);
            RelayStatus.Update(d => d with { SelfTest = "passed: " + r.Detail, Error = null });
            return;
        }

        var msg = $"Self-test failed ({r.Outcome}): {r.Detail}. The tunnel stays closed.";
        _log.LogError("relay {Msg}", msg);
        RelayStatus.Update(d => d with { State = "self-test-failed", SelfTest = "FAILED: " + r.Detail, Error = msg });
        throw new InvalidOperationException(msg);
    }

    private async Task IssueAsync(Configuration.PluginConfiguration cfg, CertStore store, string host, CancellationToken ct)
    {
        RelayStatus.Update(d => d with { State = "requesting-certificate" });
        var csr = store.CreateCsrPem(host);
        var chain = await CertificateClient.RequestAsync(cfg.ControlPlaneUrl, cfg.TunnelId, cfg.ConnectorToken, csr, cfg.ExtraTrustedRootsFile, ct).ConfigureAwait(false);
        store.Install(chain);
        _log.LogInformation("installed certificate for {Host}, valid until {NotAfter}, renew at {RenewAt}, spki {Spki}", host, store.NotAfter, store.RenewAt, store.SpkiSha256());
        RelayStatus.Update(d => d with
        {
            CertificatesIssued = d.CertificatesIssued + 1,
            LastCertificateAt = DateTimeOffset.UtcNow.ToString("O"),
        });
        PublishCert(store);
    }

    private static void PublishCert(CertStore store) => RelayStatus.Update(d => d with
    {
        CertNotAfter = store.NotAfter?.ToString("O"),
        CertRenewAt = store.RenewAt?.ToString("O"),
        Spki = store.SpkiSha256(),
    });

    /// <summary>Renews at 2/3 of the lifetime with the same identity key; new streams pick up the new chain.</summary>
    private async Task RenewLoopAsync(CertStore store, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var due = store.RenewAt;
                if (due is not null && due > DateTimeOffset.UtcNow)
                {
                    await Task.Delay(TimeSpan.FromSeconds(Math.Clamp((due.Value - DateTimeOffset.UtcNow).TotalSeconds, 0.2, 30)), ct).ConfigureAwait(false);
                    continue;
                }

                var cfg = Plugin.Instance?.Configuration ?? new Configuration.PluginConfiguration();
                await IssueAsync(cfg, store, $"{cfg.TunnelId}.{cfg.TunnelDomain}", ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (Exception ex)
            {
                _log.LogWarning("certificate renewal failed, retrying in 60s: {Message}", ex.Message);
                RelayStatus.Update(d => d with { Error = "certificate renewal failed: " + ex.Message });
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(60), ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
            }
        }
    }

    private async Task HandleStreamAsync(TunnelStream s, CertStore store, HttpForwarder fwd, CancellationToken ct)
    {
        var clientIp = s.ClientEndpoint;
        int colon = clientIp.LastIndexOf(':');
        if (colon > 0)
        {
            clientIp = clientIp[..colon].Trim('[', ']');
        }

        try
        {
            using var hs = CancellationTokenSource.CreateLinkedTokenSource(ct);
            hs.CancelAfter(TimeSpan.FromSeconds(10));
            var (hello, consumed) = await AlpnPeek.PeekAsync(s, hs.Token).ConfigureAwait(false);
            if (hello.Status != AlpnPeek.Status.Ok)
            {
                await s.ResetAsync("bad-hello").ConfigureAwait(false);
                return;
            }

            var io = new PrefixedStream(s, consumed);
            if (hello.Alpn.Contains(AlpnPeek.PairProtocol))
            {
                await HandlePairingAsync(s, io, store, ct).ConfigureAwait(false);
                return;
            }

            await HandleDeviceAsync(s, io, store, fwd, clientIp, hs, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _log.LogDebug("stream {Id} ended: {Message}", s.Id, ex.Message);
            try
            {
                await s.ResetAsync("error").ConfigureAwait(false);
            }
            catch (Exception)
            {
            }
        }
    }

    /// <summary>mTLS path: only a certificate issued by the device CA, not revoked, gets any HTTP forwarded.</summary>
    private async Task HandleDeviceAsync(TunnelStream s, Stream io, CertStore store, HttpForwarder fwd, string clientIp, CancellationTokenSource handshakeCts, CancellationToken ct)
    {
        DeviceRecord? device = null;
        await using var ssl = new SslStream(io, leaveInnerStreamOpen: false);
        await ssl.AuthenticateAsServerAsync(
            new SslServerAuthenticationOptions
            {
                ServerCertificateContext = store.Context,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http11 },
                ClientCertificateRequired = true,
                RemoteCertificateValidationCallback = (_, cert, _, _) =>
                {
                    if (cert is null)
                    {
                        return false;
                    }

                    var leaf = cert as X509Certificate2 ?? new X509Certificate2(cert);
                    if (!_svc.Ca.ValidateChain(leaf))
                    {
                        return false;
                    }

                    device = _svc.Devices.FindActive(Convert.ToHexString(DeviceCa.SpkiHash(leaf.PublicKey)).ToLowerInvariant());
                    return device is not null;
                },
            },
            handshakeCts.Token).ConfigureAwait(false);

        if (device is null)
        {
            await s.ResetAsync("no-device").ConfigureAwait(false);
            return;
        }

        using var live = CancellationTokenSource.CreateLinkedTokenSource(ct);
        using var reg = _svc.Devices.Register(device.Id, live);
        if (_svc.Devices.FindActive(device.SpkiSha256) is null)
        {
            await s.ResetAsync("revoked").ConfigureAwait(false);
            return;
        }

        _svc.Devices.Touch(device.Id);
        using var onRevoke = live.Token.Register(() =>
        {
            try
            {
                _ = s.ResetAsync("revoked");
                ssl.Dispose();
            }
            catch (Exception)
            {
            }
        });
        await fwd.ServeAsync(ssl, clientIp, live.Token).ConfigureAwait(false);
        await s.CloseWriteAsync().ConfigureAwait(false);
    }

    /// <summary>Pairing path (ALPN statocyst-pair/1): BouncyCastle TLS 1.3 with channel binding, then CPace and CSR enrolment.</summary>
    private async Task HandlePairingAsync(TunnelStream s, Stream io, CertStore store, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(30));
        using var kill = cts.Token.Register(() => _ = s.ResetAsync("pairing-timeout"));
        var chain = store.ChainDer;
        if (chain.Count == 0)
        {
            await s.ResetAsync("no-certificate").ConfigureAwait(false);
            return;
        }

        var outcome = await Task.Run(async () =>
        {
            var conn = PairingTls.Accept(io, chain, store.ExportPkcs8());
            try
            {
                var session = new PairingSession(_svc.Codes, _svc.Ca, _svc.Devices, store.SpkiHash());
                return await session.RunAsync(conn.Protocol.Stream, conn.Exporter, cts.Token).ConfigureAwait(false);
            }
            finally
            {
                try
                {
                    conn.Protocol.Close();
                }
                catch (Exception)
                {
                }
            }
        }).ConfigureAwait(false);
        _log.LogInformation("pairing session ended: {Outcome}", outcome);
        await s.CloseWriteAsync().ConfigureAwait(false);
    }

    private void AddKnownProxy(string address)
    {
        try
        {
            var net = _config.GetNetworkConfiguration();
            if (!net.KnownProxies.Contains(address))
            {
                net.KnownProxies = net.KnownProxies.Append(address).ToArray();
                _config.SaveConfiguration("network", net);
                _log.LogInformation("added {Address} to Jellyfin KnownProxies", address);
            }
        }
        catch (Exception ex)
        {
            _log.LogError(ex, "failed to configure KnownProxies");
        }
    }
}
