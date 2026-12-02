using System.Net;

namespace Jellyfin.Plugin.StatocystRelay.Connector;

/// <summary>Validation and derivation of the control plane / broker / dashboard URLs.</summary>
public static class UrlRules
{
    /// <summary>Default relay domain (placeholder until the real domain is chosen; see the design doc's open questions).</summary>
    public const string DefaultDomain = "statocyst.app";

    /// <summary>Gets the default control plane URL for a domain.</summary>
    /// <param name="domain">Relay domain.</param>
    /// <returns><c>https://api.&lt;domain&gt;</c>.</returns>
    public static string ControlPlane(string domain) => "https://api." + domain;

    /// <summary>Gets the default broker WebSocket URL for a domain.</summary>
    /// <param name="domain">Relay domain.</param>
    /// <returns><c>wss://connect.&lt;domain&gt;/v1/tunnel</c>.</returns>
    public static string Broker(string domain) => "wss://connect." + domain + "/v1/tunnel";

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

        if (u.Scheme == "wss" || (u.Scheme == "ws" && IsDevHost(u.Host)))
        {
            return true;
        }

        error = "The broker URL must use wss:// (ws:// only for localhost).";
        return false;
    }
}
