using System.Security.Cryptography;
using System.Text.Json;

namespace Jellyfin.Plugin.StatocystRelay.Ot;

/// <summary>The OT account this plugin is linked to (from plugin configuration).</summary>
/// <param name="Sub">OT user id.</param>
/// <param name="Issuer">Expected <c>iss</c>.</param>
/// <param name="JwksUrl">Where the signing keys are.</param>
public sealed record OtLink(string Sub, string Issuer, string JwksUrl);

/// <summary>Remembers pairing assertion ids until the assertion would have expired anyway, so one assertion cannot be used twice.</summary>
public sealed class JtiCache
{
    private const int MaxEntries = 4096;
    private readonly object _gate = new();
    private readonly Dictionary<string, long> _seen = new(StringComparer.Ordinal);
    private readonly Func<DateTimeOffset> _now;

    /// <summary>Initializes a new instance of the <see cref="JtiCache"/> class.</summary>
    /// <param name="now">Clock (tests).</param>
    public JtiCache(Func<DateTimeOffset>? now = null) => _now = now ?? (() => DateTimeOffset.UtcNow);

    /// <summary>Records a jti.</summary>
    /// <param name="jti">Token id.</param>
    /// <param name="expUnix">Token expiry (unix seconds); the entry is kept until then plus the leeway.</param>
    /// <returns>False if it was already seen, or the cache is full of unexpired entries (fail closed).</returns>
    public bool TryAdd(string jti, long expUnix)
    {
        var now = _now().ToUnixTimeSeconds();
        lock (_gate)
        {
            if (_seen.Count >= MaxEntries / 2)
            {
                foreach (var k in _seen.Where(kv => kv.Value < now).Select(kv => kv.Key).ToList())
                {
                    _seen.Remove(k);
                }
            }

            if (_seen.ContainsKey(jti) || _seen.Count >= MaxEntries)
            {
                return false;
            }

            _seen[jti] = expUnix + (long)OtJwtVerifier.Leeway.TotalSeconds;
            return true;
        }
    }
}

/// <summary>Pairing-assertion checks on top of <see cref="OtJwtVerifier"/> (contract D).</summary>
public sealed class OtPairingVerifier
{
    /// <summary>Header typ of a pairing assertion.</summary>
    public const string Typ = "statocyst-pair+jwt";

    /// <summary>Audience of a pairing assertion.</summary>
    public const string Audience = "statocyst-pair";

    private readonly OtJwtVerifier _jwt;
    private readonly JtiCache _jti;

    /// <summary>Initializes a new instance of the <see cref="OtPairingVerifier"/> class.</summary>
    /// <param name="jwt">Token verifier.</param>
    /// <param name="jti">Replay cache.</param>
    public OtPairingVerifier(OtJwtVerifier jwt, JtiCache jti)
    {
        _jwt = jwt;
        _jti = jti;
    }

    /// <summary>Verifies a pairing assertion against this plugin, this tunnel and this TLS session.</summary>
    /// <param name="assertion">Compact JWT.</param>
    /// <param name="link">The linked OT account.</param>
    /// <param name="tunnelId">This plugin's own tunnel id.</param>
    /// <param name="exporter">This session's own RFC 9266 tls-exporter value.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>A task that completes when the assertion is acceptable (and its jti is now spent).</returns>
    /// <exception cref="OtJwtException">The assertion is refused.</exception>
    public async Task VerifyAsync(string assertion, OtLink link, string tunnelId, byte[] exporter, CancellationToken ct)
    {
        var t = await _jwt.VerifyAsync(assertion, link.JwksUrl, link.Issuer, Audience, Typ, ct).ConfigureAwait(false);
        if (!Same(t.Str("sub"), link.Sub))
        {
            throw new OtJwtException("sub");
        }

        if (!Same(t.Str("connector_id"), tunnelId))
        {
            throw new OtJwtException("connector_id");
        }

        if (!t.Payload.TryGetProperty("cnf", out var cnf) || cnf.ValueKind != JsonValueKind.Object
            || !cnf.TryGetProperty("tls-exporter", out var cb) || cb.ValueKind != JsonValueKind.String)
        {
            throw new OtJwtException("cnf");
        }

        var theirs = B64Url.Decode(cb.GetString());
        if (theirs is not { Length: 32 } || exporter.Length != 32 || !CryptographicOperations.FixedTimeEquals(theirs, exporter))
        {
            throw new OtJwtException("channel_binding");
        }

        var jti = t.Str("jti");
        if (string.IsNullOrEmpty(jti) || jti.Length > 128)
        {
            throw new OtJwtException("jti");
        }

        t.Payload.TryGetProperty("exp", out var expEl);
        long exp = expEl.TryGetInt64(out var e) ? e : (long)expEl.GetDouble();
        if (!_jti.TryAdd(jti, exp))
        {
            throw new OtJwtException("replay");
        }
    }

    private static bool Same(string? a, string? b) =>
        a is not null && b is not null && b.Length > 0 && CryptographicOperations.FixedTimeEquals(System.Text.Encoding.UTF8.GetBytes(a), System.Text.Encoding.UTF8.GetBytes(b));
}
