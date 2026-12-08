using Jellyfin.Plugin.StatocystRelay.Ot;

namespace Jellyfin.Plugin.StatocystRelay.Account;

/// <summary>Verifies the OT jellyfin-assertion JWT (typ <c>statocyst-jellyfin+jwt</c>, aud <c>jellyfin:&lt;sid&gt;</c>).</summary>
public sealed class JellyfinAssertionVerifier
{
    /// <summary>Header typ.</summary>
    public const string Typ = "statocyst-jellyfin+jwt";

    /// <summary>Allowed clock skew on exp and nbf.</summary>
    public static readonly TimeSpan Leeway = TimeSpan.FromSeconds(30);

    private readonly OtJwtVerifier _jwt;
    private readonly JtiCache _jti;
    private readonly Func<OtEndpoints> _endpoints;
    private readonly Func<string> _sid;
    private readonly Func<DateTimeOffset> _now;

    /// <summary>Initializes a new instance of the <see cref="JellyfinAssertionVerifier"/> class.</summary>
    /// <param name="jwt">Token verifier (signature, typ, iss, aud).</param>
    /// <param name="jti">Replay cache (own instance, bounded).</param>
    /// <param name="endpoints">OT issuer and JWKS.</param>
    /// <param name="sid">This server's id: lowercase hex, no dashes.</param>
    /// <param name="now">Clock (tests).</param>
    public JellyfinAssertionVerifier(OtJwtVerifier jwt, JtiCache jti, Func<OtEndpoints> endpoints, Func<string> sid, Func<DateTimeOffset>? now = null)
    {
        _jwt = jwt;
        _jti = jti;
        _endpoints = endpoints;
        _sid = sid;
        _now = now ?? (() => DateTimeOffset.UtcNow);
    }

    /// <summary>Normalizes a Jellyfin server id: lowercase, no dashes.</summary>
    /// <param name="id">Server id text.</param>
    /// <returns>The normalized id.</returns>
    public static string NormalizeSid(string id) => id.Replace("-", string.Empty, StringComparison.Ordinal).ToLowerInvariant();

    /// <summary>Verifies an assertion and spends its jti.</summary>
    /// <param name="assertion">Compact JWT.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>The OT user id (<c>sub</c>).</returns>
    /// <exception cref="OtJwtException">The assertion is refused.</exception>
    public async Task<string> VerifyAsync(string assertion, CancellationToken ct)
    {
        var ep = _endpoints();
        var t = await _jwt.VerifyAsync(assertion, ep.JwksUrl, ep.Issuer, "jellyfin:" + _sid(), Typ, ct).ConfigureAwait(false);
        var now = _now().ToUnixTimeSeconds();
        var leeway = (long)Leeway.TotalSeconds;
        if (!Num(t, "exp", out var exp) || !Num(t, "nbf", out var nbf))
        {
            throw new OtJwtException("times");
        }

        if (exp + leeway < now)
        {
            throw new OtJwtException("expired");
        }

        if (nbf - leeway > now)
        {
            throw new OtJwtException("nbf_future");
        }

        var sub = t.Str("sub");
        if (string.IsNullOrEmpty(sub) || sub.Length > 128)
        {
            throw new OtJwtException("sub");
        }

        var jti = t.Str("jti");
        if (string.IsNullOrEmpty(jti) || jti.Length > 128)
        {
            throw new OtJwtException("jti");
        }

        if (!_jti.TryAdd(jti, exp))
        {
            throw new OtJwtException("replay");
        }

        return sub;
    }

    private static bool Num(OtToken t, string name, out long v)
    {
        v = 0;
        if (!t.Payload.TryGetProperty(name, out var e) || e.ValueKind != System.Text.Json.JsonValueKind.Number)
        {
            return false;
        }

        if (e.TryGetInt64(out v))
        {
            return true;
        }

        v = (long)e.GetDouble();
        return true;
    }
}
