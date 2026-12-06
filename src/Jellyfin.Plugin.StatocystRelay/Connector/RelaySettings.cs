using Jellyfin.Plugin.StatocystRelay.Configuration;

namespace Jellyfin.Plugin.StatocystRelay.Connector;

/// <summary>Effective settings of one lifecycle pass (configuration plus defaults plus the dev environment override).</summary>
public sealed record RelaySettings
{
    public bool Enabled { get; init; } = true;

    public string ControlPlaneUrl { get; init; } = string.Empty;

    public string BrokerUrl { get; init; } = string.Empty;

    public string DashboardUrl { get; init; } = string.Empty;

    /// <summary>Gets the static dev token (dev override), or null in normal operation.</summary>
    public string? DevToken { get; init; }

    public string? DevTunnelId { get; init; }

    public string DevTunnelDomain { get; init; } = UrlRules.DefaultTunnelDomain;

    /// <summary>Gets the control plane URL the dev override set explicitly (empty: self-signed certificate).</summary>
    public string? DevControlPlane { get; init; }

    public string? ExtraRootsFile { get; init; }

    /// <summary>Gets why the settings are unusable (for the status page), or null.</summary>
    public string? Problem { get; init; }

    public bool IsDev => !string.IsNullOrEmpty(DevToken) && !string.IsNullOrEmpty(DevTunnelId);

    /// <summary>Builds the effective settings.</summary>
    /// <param name="c">Plugin configuration.</param>
    /// <param name="env">Environment lookup (STATOCYST_RELAY_DEV_TOKEN, STATOCYST_RELAY_DEV_TUNNEL_ID, STATOCYST_RELAY_DEV=1 allows any http URL).</param>
    /// <returns>The settings.</returns>
    public static RelaySettings From(PluginConfiguration c, Func<string, string?> env)
    {
        var domain = string.IsNullOrWhiteSpace(c.RelayDomain) ? UrlRules.DefaultDomain : c.RelayDomain.Trim();
        var devToken = NonEmpty(env("STATOCYST_RELAY_DEV_TOKEN")) ?? NonEmpty(c.ConnectorToken);
        var devId = NonEmpty(env("STATOCYST_RELAY_DEV_TUNNEL_ID")) ?? NonEmpty(c.TunnelId);
        var explicitCp = NonEmpty(c.ControlPlaneUrl);
        var s = new RelaySettings
        {
            Enabled = c.Enabled,
            ControlPlaneUrl = (explicitCp ?? UrlRules.ControlPlane(domain)).TrimEnd('/'),
            BrokerUrl = NonEmpty(c.BrokerUrl) ?? UrlRules.Broker(domain),
            DashboardUrl = (NonEmpty(c.DashboardUrl) ?? UrlRules.Dashboard(domain)).TrimEnd('/'),
            DevToken = devToken,
            DevTunnelId = devId,
            DevTunnelDomain = string.IsNullOrWhiteSpace(c.TunnelDomain) ? UrlRules.DefaultTunnelDomain : c.TunnelDomain,
            DevControlPlane = explicitCp,
            ExtraRootsFile = NonEmpty(c.ExtraTrustedRootsFile),
        };
        if (env("STATOCYST_RELAY_DEV") == "1")
        {
            return s;
        }

        string? err = null;
        if (!UrlRules.ValidateBaseUrl(s.ControlPlaneUrl, out err))
        {
            return s with { Problem = "Control plane URL: " + err };
        }

        if (!UrlRules.ValidateBaseUrl(s.DashboardUrl, out err))
        {
            return s with { Problem = "Dashboard URL: " + err };
        }

        if (!UrlRules.ValidateBrokerUrl(s.BrokerUrl, out err))
        {
            return s with { Problem = "Broker URL: " + err };
        }

        return s;
    }

    private static string? NonEmpty(string? v) => string.IsNullOrWhiteSpace(v) ? null : v.Trim();
}
