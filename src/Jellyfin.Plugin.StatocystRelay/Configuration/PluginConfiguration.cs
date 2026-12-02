using MediaBrowser.Model.Plugins;

namespace Jellyfin.Plugin.StatocystRelay.Configuration;

/// <summary>Plugin settings (S1: static dev values).</summary>
public class PluginConfiguration : BasePluginConfiguration
{
    /// <summary>Gets or sets the broker WebSocket URL, e.g. ws://broker:7444/v1/tunnel.</summary>
    public string BrokerUrl { get; set; } = "ws://127.0.0.1:7444/v1/tunnel";

    /// <summary>Gets or sets the static dev connector token.</summary>
    public string ConnectorToken { get; set; } = "dev-token";

    /// <summary>Gets or sets the tunnel id (host label).</summary>
    public string TunnelId { get; set; } = "abcde12345";

    /// <summary>Gets or sets the tunnel base domain.</summary>
    public string TunnelDomain { get; set; } = "tunnel.localtest";

    /// <summary>Gets or sets Jellyfin's local URL the forwarder connects to.</summary>
    public string JellyfinUrl { get; set; } = "http://127.0.0.1:8096";

    /// <summary>
    /// Gets or sets a value indicating whether the plugin adds its own source address to Jellyfin's
    /// KnownProxies at startup (spike experiment; see FINDINGS.md).
    /// </summary>
    public bool ConfigureKnownProxies { get; set; }

    /// <summary>
    /// Gets or sets a value indicating whether the forwarder sends the per-process secret header that the in-process
    /// trust middleware honours (see RelayTrust). This is the recommended default; turn it off only to reproduce the
    /// KnownProxies variants of the S1 matrix.
    /// </summary>
    public bool UseSecretHeader { get; set; } = true;

    /// <summary>Gets or sets a value indicating whether the startup self-test gates the tunnel (leave on).</summary>
    public bool SelfTestEnabled { get; set; } = true;

    /// <summary>Gets or sets the control plane base URL, e.g. https://api.localtest. Empty = dev self-signed certificate.</summary>
    public string ControlPlaneUrl { get; set; } = string.Empty;

    /// <summary>Gets or sets an optional PEM bundle of extra trusted roots for the control plane and broker (dev/staging).</summary>
    public string ExtraTrustedRootsFile { get; set; } = string.Empty;
}
