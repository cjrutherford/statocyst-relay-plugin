using System.Net.Security;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Jellyfin.Plugin.StatocystRelay.Devices;
using Jellyfin.Plugin.StatocystRelay.Http;
using Jellyfin.Plugin.StatocystRelay.Pairing;
using Jellyfin.Plugin.StatocystRelay.Sharing;
using Jellyfin.Plugin.StatocystRelay.Tunnel;
using WebSocketStream = Jellyfin.Plugin.StatocystRelay.Tunnel.WebSocketStream;
using MediaBrowser.Common.Configuration;
using MediaBrowser.Common.Net;
using Jellyfin.Plugin.StatocystRelay.Connector;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.StatocystRelay;

/// <summary>Runs one broker connection: self-test, dial, HELLO, accept OPEN streams, terminate TLS and forward HTTP to Jellyfin.</summary>
public sealed class RelayService : ITunnelRunner
{
    private readonly ILogger<RelayService> _log;
    private readonly IConfigurationManager _config;
    private readonly RelayServices _svc;
    private readonly string _jellyfinVersion;
    private readonly MediaBrowser.Controller.Library.ILibraryManager _library;
    private readonly MediaBrowser.Controller.MediaEncoding.IMediaEncoder _encoder;
    private volatile string? _publicHost;
    private IShareMedia? _media;

    /// <summary>Initializes a new instance of the <see cref="RelayService"/> class.</summary>
    /// <param name="log">Logger.</param>
    /// <param name="config">Jellyfin configuration manager.</param>
    /// <param name="svc">Persistent security state.</param>
    /// <param name="jellyfinVersion">Jellyfin version string for the HELLO.</param>
    /// <param name="library">Jellyfin's library (song sharing resolves the shared file).</param>
    /// <param name="encoder">Jellyfin's media encoder (locates ffmpeg).</param>
    /// <param name="media">Shared media pipeline (null: created on first use).</param>
    public RelayService(ILogger<RelayService> log, IConfigurationManager config, RelayServices svc, string jellyfinVersion, MediaBrowser.Controller.Library.ILibraryManager library, MediaBrowser.Controller.MediaEncoding.IMediaEncoder encoder, IShareMedia? media = null)
    {
        _media = media;
        _library = library;
        _encoder = encoder;
        _log = log;
        _config = config;
        _svc = svc;
        _jellyfinVersion = jellyfinVersion;
    }

    /// <inheritdoc />
    public async Task RunAsync(TunnelTarget target, Action connected, Action<byte[]> ctrl, CancellationToken ct)
    {
        var cfg = Plugin.Instance?.Configuration ?? new Configuration.PluginConfiguration();
        var upstream = new Uri(cfg.JellyfinUrl);
        _publicHost = target.Host;
        _media ??= new JellyfinShareMedia(_library, _encoder, _svc.Dir, _log);
        var secret = cfg.UseSecretHeader ? RelaySecret.Value : null;
        var selfTestForwarder = new HttpForwarder(upstream, _log) { SecretHeader = secret };
        var forwarder = new HttpForwarder(upstream, _log)
        {
            SecretHeader = secret,
            Interceptor = new ShareHandler(
                _svc.Shares,
                _media,
                new JellyfinShareAuthorizer(() => Plugin.Instance?.Configuration.JellyfinUrl ?? cfg.JellyfinUrl, _log),
                () => Plugin.Instance?.Configuration.AllowSongSharing ?? true,
                () => _publicHost,
                upstream.AbsolutePath,
                _log),
        };

        if (cfg.ConfigureKnownProxies)
        {
            AddKnownProxy(System.Net.IPAddress.Loopback.ToString());
        }

        // 1. Refuse to open the tunnel unless Jellyfin classifies relayed clients as remote.
        if (cfg.SelfTestEnabled)
        {
            await SelfTestOrThrowAsync(selfTestForwarder, ct).ConfigureAwait(false);
        }

        // 2. Tunnel. The certificate is installed by the connector lifecycle before this runs.
        var store = _svc.Store;
        using var ws = new ClientWebSocket();
        ws.Options.RemoteCertificateValidationCallback = TrustValidator.Create(target.ExtraRootsFile);
        await ws.ConnectAsync(new Uri(target.BrokerUrl), ct).ConfigureAwait(false);
        var mux = new TunnelMux(new WebSocketStream(ws));
        mux.OnCtrl = p =>
        {
            _log.LogInformation("broker ctrl: {Ctrl}", Encoding.UTF8.GetString(p));
            ctrl(p);
        };
        mux.OnStream = s => HandleStreamAsync(s, store, forwarder, ct);
        var hello = JsonSerializer.SerializeToUtf8Bytes(new
        {
            v = 1,
            token = target.Token,
            plugin = typeof(RelayService).Assembly.GetName().Version?.ToString(),
            jellyfin = _jellyfinVersion,
        });
        await mux.SendHelloAsync(hello).ConfigureAwait(false);
        _log.LogInformation("relay tunnel connected to {Url} as {Host}", target.BrokerUrl, target.Host);
        connected();
        await mux.RunAsync(ct).ConfigureAwait(false);
        _log.LogInformation("relay tunnel closed");
    }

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

    private async Task HandleStreamAsync(TunnelStream s, CertStore store, HttpForwarder fwd, CancellationToken ct)
    {
        var clientIp = s.ClientEndpoint;
        int colon = clientIp.LastIndexOf(':');
        if (colon > 0)
        {
            clientIp = clientIp[..colon].Trim('[', ']');
        }

        var safeIp = UrlRules.NormalizeClientIp(clientIp);
        if (safeIp is null)
        {
            _log.LogWarning("refusing stream with unusable client address");
            await s.ResetAsync("bad-client-ip").ConfigureAwait(false);
            return;
        }

        clientIp = safeIp;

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
                // The certificate is requested but not required: a connection without a valid device certificate is anonymous and may
                // only reach /s/* (ShareHandler). Anything else on it is dropped before a byte reaches Jellyfin.
                ClientCertificateRequired = true,
                AllowTlsResume = false, // every connection must run the registry check in the validation callback
                RemoteCertificateValidationCallback = (_, cert, _, _) =>
                {
                    if (cert is null)
                    {
                        return true; // anonymous
                    }

                    var leaf = cert as X509Certificate2 ?? new X509Certificate2(cert);
                    if (_svc.Ca.ValidateChain(leaf))
                    {
                        device = _svc.Devices.FindActive(Convert.ToHexString(DeviceCa.SpkiHash(leaf.PublicKey)).ToLowerInvariant());
                    }

                    return true; // invalid, foreign or revoked certificates are treated like no certificate
                },
            },
            handshakeCts.Token).ConfigureAwait(false);

        if (device is null)
        {
            // Anonymous: no device registration, no revocation hook, no Touch. The interceptor admits /s/* only.
            await fwd.ServeAsync(ssl, new RequestContext(clientIp, null), ct).ConfigureAwait(false);
            await s.CloseWriteAsync().ConfigureAwait(false);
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
        await fwd.ServeAsync(ssl, new RequestContext(clientIp, device), live.Token).ConfigureAwait(false);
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

        if (!await _svc.PairingGate.WaitAsync(0, CancellationToken.None).ConfigureAwait(false))
        {
            await s.ResetAsync("pairing-busy").ConfigureAwait(false);
            return;
        }

        try
        {
            await RunPairingAsync(s, io, store, chain, cts).ConfigureAwait(false);
        }
        finally
        {
            _svc.PairingGate.Release();
        }
    }

    private async Task RunPairingAsync(TunnelStream s, Stream io, CertStore store, IReadOnlyList<byte[]> chain, CancellationTokenSource cts)
    {
        var outcome = await Task.Run(async () =>
        {
            var conn = PairingTls.Accept(io, chain, store.ExportPkcs8());
            try
            {
                var session = new PairingSession(_svc.Codes, _svc.Ca, _svc.Devices, store.SpkiHash(), _svc.OtPairing, CurrentOtLink, OwnTunnelId);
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

    /// <summary>The OT account this plugin is linked to, or null (OT pairing is then refused).</summary>
    private static Ot.OtLink? CurrentOtLink()
    {
        var c = Plugin.Instance?.Configuration;
        return c is null || string.IsNullOrEmpty(c.OtSub) || string.IsNullOrEmpty(c.OtIssuer) || string.IsNullOrEmpty(c.OtJwksUrl) ? null : new Ot.OtLink(c.OtSub, c.OtIssuer, c.OtJwksUrl);
    }

    /// <summary>This plugin's tunnel id: the first label of the tunnel host (what the relay returns as connector_id).</summary>
    private string? OwnTunnelId()
    {
        var h = _publicHost;
        var dot = h?.IndexOf('.') ?? -1;
        return h is null ? null : dot > 0 ? h[..dot] : h;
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
