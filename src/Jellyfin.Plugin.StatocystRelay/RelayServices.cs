using Jellyfin.Plugin.StatocystRelay.Devices;
using Jellyfin.Plugin.StatocystRelay.Pairing;
using Jellyfin.Plugin.StatocystRelay.Sharing;
using Jellyfin.Plugin.StatocystRelay.Ot;
using MediaBrowser.Common.Configuration;

namespace Jellyfin.Plugin.StatocystRelay;

/// <summary>Singleton holding the plugin's persistent security state (identity key, device CA, devices, pairing code).</summary>
public sealed class RelayServices
{
    /// <summary>Initializes a new instance of the <see cref="RelayServices"/> class.</summary>
    /// <param name="paths">Jellyfin application paths.</param>
    public RelayServices(IApplicationPaths paths)
    {
        var dir = Dir = Path.Combine(paths.DataPath, "statocyst-relay");
        Store = CertStore.Open(dir);
        Ca = DeviceCa.Open(dir);
        Store.SetClientCa(Ca.CaCertDer);
        Devices = DeviceRegistry.Open(dir);
        Shares = ShareStore.Open(dir);
        AccountLinks = Account.AccountLinkStore.Open(dir);
        AccountJti = new JtiCache();
        Codes = new PairingCodeManager { RequireArming = true };
        PairingGate = new SemaphoreSlim(4, 4);
        OtHttp = new Lazy<HttpClient>(() => Connector.ConnectorApi.CreateClient(Plugin.Instance?.Configuration.ExtraTrustedRootsFile));
        OtKeys = new OtKeyStore(FetchJwksAsync);
        OtVerifier = new OtJwtVerifier(OtKeys);
        OtPairing = new OtPairingVerifier(OtVerifier, new JtiCache());
    }

    /// <summary>Gets the Statocyst account links (sign in to Jellyfin with a Statocyst account).</summary>
    public Account.AccountLinkStore AccountLinks { get; }

    /// <summary>Gets the replay cache of the jellyfin assertions.</summary>
    public JtiCache AccountJti { get; }

    /// <summary>Gets the HTTP client for Optimistic Tanuki (device flow and JWKS); created on first use. Never follows redirects.</summary>
    public Lazy<HttpClient> OtHttp { get; }

    /// <summary>Gets the OT signing keys (JWKS cache), shared by sign-in and pairing.</summary>
    public OtKeyStore OtKeys { get; }

    /// <summary>Gets the OT token verifier.</summary>
    public OtJwtVerifier OtVerifier { get; }

    /// <summary>Gets the pairing assertion verifier (with its jti replay cache).</summary>
    public OtPairingVerifier OtPairing { get; }

    private async Task<string> FetchJwksAsync(string url, CancellationToken ct)
    {
        if (!Connector.UrlRules.ValidateBaseUrl(url, out _))
        {
            throw new HttpRequestException("JWKS URL not allowed");
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(10));
        using var res = await OtHttp.Value.GetAsync(url, cts.Token).ConfigureAwait(false);
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
    }

    /// <summary>Gets the plugin data directory (identity key, connector identity, device CA, devices).</summary>
    public string Dir { get; }

    /// <summary>Gets the identity key and certificate store.</summary>
    public CertStore Store { get; }

    /// <summary>Gets the device CA.</summary>
    public DeviceCa Ca { get; }

    /// <summary>Gets the device registry.</summary>
    public DeviceRegistry Devices { get; }

    /// <summary>Gets the song share links and their cookie sessions.</summary>
    public ShareStore Shares { get; }

    /// <summary>Gets the cap on concurrent pairing sessions, so pairing cannot starve the tunnel's stream budget.</summary>
    public SemaphoreSlim PairingGate { get; }

    /// <summary>Gets the pairing code manager.</summary>
    public PairingCodeManager Codes { get; }
}
