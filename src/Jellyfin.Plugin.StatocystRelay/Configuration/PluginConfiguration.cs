using MediaBrowser.Model.Plugins;

namespace Jellyfin.Plugin.StatocystRelay.Configuration;

/// <summary>Plugin settings (S1: static dev values).</summary>
public class PluginConfiguration : BasePluginConfiguration
{
    /// <summary>Gets or sets a value indicating whether the relay is on (off: no tunnel, no polling).</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Gets or sets the relay base domain. Control plane, broker and dashboard URLs derive from it unless overridden.</summary>
    public string RelayDomain { get; set; } = Connector.UrlRules.DefaultDomain;

    /// <summary>Gets or sets the dashboard URL users open to link the server (empty: derived from the domain).</summary>
    public string DashboardUrl { get; set; } = string.Empty;

    /// <summary>Gets or sets the broker WebSocket URL override (empty: wss://&lt;domain&gt;/v1/tunnel).</summary>
    public string BrokerUrl { get; set; } = string.Empty;

    /// <summary>Gets or sets the static dev connector token (dev override together with TunnelId, or env STATOCYST_RELAY_DEV_TOKEN). Empty in normal use.</summary>
    public string ConnectorToken { get; set; } = string.Empty;

    /// <summary>Gets or sets the static dev tunnel id (host label). Empty in normal use.</summary>
    public string TunnelId { get; set; } = string.Empty;

    /// <summary>Gets or sets the tunnel base domain for the static dev override.</summary>
    public string TunnelDomain { get; set; } = Connector.UrlRules.DefaultTunnelDomain;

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

    /// <summary>Gets or sets the control plane base URL override (empty: https://&lt;domain&gt;, by default https://relay.statocyst.app). https only, http for localhost/dev hosts. In the static dev override, empty means a self-signed certificate.</summary>
    public string ControlPlaneUrl { get; set; } = string.Empty;

    /// <summary>Gets or sets an optional PEM bundle of extra trusted roots for the control plane and broker (dev/staging).</summary>
    public string ExtraTrustedRootsFile { get; set; } = string.Empty;

    /// <summary>Gets or sets a value indicating whether song sharing (single-use links to one track, served by the plugin) is allowed.</summary>
    public bool AllowSongSharing { get; set; } = true;

    /// <summary>
    /// Gets or sets the public https address of this Jellyfin server used in direct share links (empty: Jellyfin's PublishedServerUrl when https,
    /// else the address the sender used, when it is a public DNS name over https). Must be https.
    /// </summary>
    public string PublicUrl { get; set; } = string.Empty;

    /// <summary>Gets or sets the Optimistic Tanuki OAuth base URL (device authorization and token endpoints). Never the relay.</summary>
    public string OtOauthBase { get; set; } = Ot.OtEndpoints.DefaultOauthBase;

    /// <summary>Gets or sets the expected token issuer used when signing in.</summary>
    public string OtIssuerUrl { get; set; } = Ot.OtEndpoints.DefaultIssuer;

    /// <summary>Gets or sets the JWKS URL override (empty: <c>OtOauthBase</c>/jwks.json).</summary>
    public string OtJwksUrlOverride { get; set; } = string.Empty;

    /// <summary>Gets or sets the linked OT user id (<c>sub</c>). Empty means no account is linked and OT pairing is refused.</summary>
    public string OtSub { get; set; } = string.Empty;

    /// <summary>Gets or sets the issuer recorded when the account was linked; pairing assertions must carry it.</summary>
    public string OtIssuer { get; set; } = string.Empty;

    /// <summary>Gets or sets the JWKS URL recorded when the account was linked; pairing assertions are verified against it.</summary>
    public string OtJwksUrl { get; set; } = string.Empty;

    /// <summary>Gets or sets the linked account's email (display only).</summary>
    public string OtEmail { get; set; } = string.Empty;

    /// <summary>Gets or sets a value indicating whether Statocyst account sign-in (link and sign-in endpoints) is on.</summary>
    public bool AllowAccountSignIn { get; set; } = true;

    /// <summary>Gets or sets a value indicating whether administrator accounts may link and sign in with a Statocyst account.</summary>
    public bool AllowAccountSignInForAdmins { get; set; }
}
