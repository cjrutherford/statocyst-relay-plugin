using Jellyfin.Plugin.StatocystRelay.Devices;
using Jellyfin.Plugin.StatocystRelay.Pairing;
using Jellyfin.Plugin.StatocystRelay.Sharing;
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
        Codes = new PairingCodeManager { RequireArming = true };
        PairingGate = new SemaphoreSlim(4, 4);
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
