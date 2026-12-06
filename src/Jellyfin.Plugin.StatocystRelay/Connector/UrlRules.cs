using System.Net;

namespace Jellyfin.Plugin.StatocystRelay.Connector;

/// <summary>Validation and derivation of the control plane / broker / dashboard URLs.</summary>
public static class UrlRules
{
    /// <summary>Default relay domain: the production Statocyst Relay. The control plane, dashboard and broker WebSocket all live on it.</summary>
    public const string DefaultDomain = "relay.statocyst.app";

    /// <summary>Default tunnel base domain (tunnels are <c>&lt;id&gt;.tunnel.relay.statocyst.app</c>), used by the static dev override.</summary>
    public const string DefaultTunnelDomain = "tunnel." + DefaultDomain;

    /// <summary>Gets the default control plane URL for a domain.</summary>
    /// <param name="domain">Relay domain.</param>
    /// <returns><c>https://&lt;domain&gt;</c>.</returns>
    public static string ControlPlane(string domain) => "https://" + domain;

    /// <summary>Gets the default broker WebSocket URL for a domain.</summary>
    /// <param name="domain">Relay domain.</param>
    /// <returns><c>wss://&lt;domain&gt;/v1/tunnel</c>.</returns>
    public static string Broker(string domain) => "wss://" + domain + "/v1/tunnel";

    /// <summary>Gets the default dashboard URL for a domain.</summary>
    /// <param name="domain">Relay domain.</param>
    /// <returns><c>https://&lt;domain&gt;</c>.</returns>
    public static string Dashboard(string domain) => "https://" + domain;

    /// <summary>True for hosts where plain http is acceptable: localhost, loopback and dev-only TLDs.</summary>
    /// <param name="host">Host name or address.</param>
    /// <returns>Whether http is allowed.</returns>
    public static bool IsDevHost(string host)
    {
        host = host.Trim('[', ']').ToLowerInvariant();
        if (IPAddress.TryParse(host, out var ip))
        {
            return IPAddress.IsLoopback(ip);
        }

        return host == "localhost" || host.EndsWith(".localhost", StringComparison.Ordinal) || host.EndsWith(".localtest", StringComparison.Ordinal) || host.EndsWith(".test", StringComparison.Ordinal) || host == "localtest";
    }

    /// <summary>
    /// Normalises a broker-supplied client address for use in X-Forwarded-For. Rejects anything that is not a public
    /// unicast IP literal: a loopback, private or link-local value would make Jellyfin classify a remote client as local,
    /// and free text could inject header lines.
    /// </summary>
    /// <param name="raw">Address from the broker.</param>
    /// <returns>Canonical text, or null if unacceptable.</returns>
    public static string? NormalizeClientIp(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Length > 45 || !IPAddress.TryParse(raw.Trim('[', ']'), out var ip))
        {
            return null;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (IPAddress.IsLoopback(ip) || IPAddress.Any.Equals(ip) || IPAddress.IPv6Any.Equals(ip) || ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast)
        {
            return null;
        }

        var b = ip.GetAddressBytes();
        if (b.Length == 4)
        {
            bool bad = b[0] == 10 || b[0] == 0 || b[0] >= 224 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254) || (b[0] == 100 && b[1] >= 64 && b[1] <= 127);
            return bad ? null : ip.ToString();
        }

        return (b[0] & 0xFE) == 0xFC ? null : ip.ToString(); // fc00::/7 unique-local
    }

    /// <summary>Validates a control plane or dashboard base URL: https, or http for localhost/dev hosts only.</summary>
    /// <param name="url">The URL.</param>
    /// <param name="error">Why it was refused.</param>
    /// <returns>Whether it is acceptable.</returns>
    public static bool ValidateBaseUrl(string? url, out string? error)
    {
        error = null;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || string.IsNullOrEmpty(u.Host))
        {
            error = "Enter a full URL such as https://api.example.com.";
            return false;
        }

        if (!string.IsNullOrEmpty(u.UserInfo) || !string.IsNullOrEmpty(u.Query) || !string.IsNullOrEmpty(u.Fragment))
        {
            error = "The URL must not contain credentials, a query or a fragment.";
            return false;
        }

        if (u.Scheme == Uri.UriSchemeHttps)
        {
            return true;
        }

        if (u.Scheme == Uri.UriSchemeHttp && IsDevHost(u.Host))
        {
            return true;
        }

        error = u.Scheme == Uri.UriSchemeHttp ? "Plain http is only allowed for localhost and development hosts; use https." : "The URL must start with https://.";
        return false;
    }

    /// <summary>Validates the broker URL: wss, or ws for localhost/dev hosts only.</summary>
    /// <param name="url">The URL.</param>
    /// <param name="error">Why it was refused.</param>
    /// <returns>Whether it is acceptable.</returns>
    public static bool ValidateBrokerUrl(string? url, out string? error)
    {
        error = null;
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || string.IsNullOrEmpty(u.Host))
        {
            error = "Enter a full wss:// URL.";
            return false;
        }

        if (!string.IsNullOrEmpty(u.UserInfo) || !string.IsNullOrEmpty(u.Fragment))
        {
            error = "The broker URL must not contain credentials or a fragment.";
            return false;
        }

        if (u.Scheme == "wss" || (u.Scheme == "ws" && IsDevHost(u.Host)))
        {
            return true;
        }

        error = "The broker URL must use wss:// (ws:// only for localhost).";
        return false;
    }
}
