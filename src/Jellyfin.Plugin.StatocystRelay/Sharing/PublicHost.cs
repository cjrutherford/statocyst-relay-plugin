using System.Globalization;
using System.Net;

namespace Jellyfin.Plugin.StatocystRelay.Sharing;

/// <summary>
/// Hostname rules for direct sharing: is this a name that anyone on the internet could plausibly resolve? Purely lexical.
/// There is deliberately no DNS lookup in the request path (it would be slow, spoofable by split-horizon DNS and an
/// availability risk); the rules only reject names that cannot be public. An admin whose public name is odd can set the
/// Public URL setting, which is not subject to the DNS-name rules.
/// </summary>
public static class PublicHost
{
    private static readonly string[] PrivateSuffixes = { ".localhost", ".local", ".lan", ".home.arpa", ".internal", ".localdomain" };

    /// <summary>Gets whether <paramref name="host"/> (no port) is a public-looking DNS name.</summary>
    /// <param name="host">Hostname, without port.</param>
    /// <returns>False for IP literals, localhost, single labels and the private suffixes (.local .lan .home.arpa .internal .localdomain).</returns>
    public static bool IsPublicDnsName(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        var h = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (h.Length == 0 || h.StartsWith('[') || IPAddress.TryParse(h, out _))
        {
            return false;
        }

        try
        {
            h = new IdnMapping().GetAscii(h);
        }
        catch (ArgumentException)
        {
            return false;
        }

        if (h.Length > 253 || h == "localhost")
        {
            return false;
        }

        var labels = h.Split('.');
        if (labels.Length < 2)
        {
            return false;
        }

        foreach (var l in labels)
        {
            if (l.Length is 0 or > 63 || l[0] == '-' || l[^1] == '-' || !l.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'))
            {
                return false;
            }
        }

        if (labels[^1].All(char.IsAsciiDigit))
        {
            return false; // "10.0.0" or "1.2.3.4.5": a numeric TLD is not a name
        }

        foreach (var suffix in PrivateSuffixes)
        {
            if (h.EndsWith(suffix, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Splits "host", "host:port" or "[v6]:port" into host and port (null when absent).</summary>
    /// <param name="hostPort">Host header style text.</param>
    /// <returns>Host and port.</returns>
    public static (string Host, int? Port) Split(string hostPort)
    {
        var t = hostPort.Trim();
        if (t.StartsWith('['))
        {
            int e = t.IndexOf(']');
            var hv = e < 0 ? t : t[..(e + 1)];
            return (hv, e >= 0 && e + 2 < t.Length && t[e + 1] == ':' && int.TryParse(t[(e + 2)..], NumberStyles.None, CultureInfo.InvariantCulture, out var p6) ? p6 : null);
        }

        int c = t.LastIndexOf(':');
        if (c > 0 && t.IndexOf(':') == c && int.TryParse(t[(c + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var p))
        {
            return (t[..c], p);
        }

        return (t, null);
    }

    /// <summary>Works out the link base URL (no trailing slash) in the documented order.</summary>
    /// <param name="configured">The plugin's Public URL setting.</param>
    /// <param name="published">Jellyfin's PublishedServerUrl.</param>
    /// <param name="scheme">Request scheme as Jellyfin sees it (after its own forwarded-proto handling).</param>
    /// <param name="hostPort">Request Host (with port when present).</param>
    /// <param name="pathBase">Jellyfin's base path ("" or "/jellyfin").</param>
    /// <returns>The base URL, or null with the reason.</returns>
    public static (string? Url, string? Reason) ResolveBase(string? configured, string? published, string? scheme, string? hostPort, string? pathBase)
    {
        var c = HttpsBase(configured);
        if (c is not null)
        {
            return (c, null);
        }

        var p = HttpsBase(published);
        if (p is not null)
        {
            return (p, null);
        }

        if (string.Equals(scheme, "https", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(hostPort))
        {
            var (h, port) = Split(hostPort);
            if (IsPublicDnsName(h))
            {
                var pb = (pathBase ?? string.Empty).TrimEnd('/');
                return ($"https://{h.ToLowerInvariant()}{(port is null or 443 ? string.Empty : ":" + port.Value.ToString(CultureInfo.InvariantCulture))}{pb}", null);
            }
        }

        return (null, "no_public_url");
    }

    /// <summary>Validates an explicit URL (Public URL setting or PublishedServerUrl): absolute https, no query or fragment.</summary>
    /// <param name="url">Candidate.</param>
    /// <returns>Normalized URL without trailing slash, or null.</returns>
    public static string? HttpsBase(string? url)
    {
        if (string.IsNullOrWhiteSpace(url) || !Uri.TryCreate(url.Trim(), UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps || u.Host.Length == 0 || u.Query.Length > 0 || u.Fragment.Length > 0 || u.UserInfo.Length > 0)
        {
            return null;
        }

        return u.GetLeftPart(UriPartial.Path).TrimEnd('/');
    }
}
