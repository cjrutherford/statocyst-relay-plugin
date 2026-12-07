using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Jellyfin.Plugin.StatocystRelay.Ot;

/// <summary>A token was refused; <see cref="Reason"/> is a short code for logs and tests (never the token).</summary>
public sealed class OtJwtException : Exception
{
    /// <summary>Initializes a new instance of the <see cref="OtJwtException"/> class.</summary>
    /// <param name="reason">Short reason code.</param>
    public OtJwtException(string reason)
        : base("token rejected: " + reason) => Reason = reason;

    /// <summary>Gets the short reason code.</summary>
    public string Reason { get; }
}

/// <summary>Base64url without padding.</summary>
public static class B64Url
{
    /// <summary>Encodes bytes.</summary>
    /// <param name="b">Bytes.</param>
    /// <returns>Unpadded base64url text.</returns>
    public static string Encode(ReadOnlySpan<byte> b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Decodes unpadded base64url (strict: no padding, no other alphabet).</summary>
    /// <param name="s">Text.</param>
    /// <returns>The bytes, or null when malformed.</returns>
    public static byte[]? Decode(string? s)
    {
        if (string.IsNullOrEmpty(s) || s.Length > 16384 || s.Contains('=') || s.Contains('+') || s.Contains('/'))
        {
            return null;
        }

        var t = s.Replace('-', '+').Replace('_', '/');
        t = t.PadRight(t.Length + ((4 - (t.Length % 4)) % 4), '=');
        try
        {
            return Convert.FromBase64String(t);
        }
        catch (FormatException)
        {
            return null;
        }
    }
}

/// <summary>
/// Caches Ed25519 verification keys from an OT JWKS document. A key is looked up by <c>kid</c>; an unknown kid triggers a
/// refetch, at most once per <see cref="MinRefetch"/> per JWKS URL.
/// </summary>
public sealed class OtKeyStore
{
    /// <summary>Minimum time between two fetches of the same JWKS URL.</summary>
    public static readonly TimeSpan MinRefetch = TimeSpan.FromSeconds(60);

    /// <summary>How long a fetched key set is served without refetching.</summary>
    public static readonly TimeSpan Ttl = TimeSpan.FromMinutes(5);

    private const int MaxKeys = 16;

    private readonly Func<string, CancellationToken, Task<string>> _fetch;
    private readonly Func<DateTimeOffset> _now;
    private readonly object _gate = new();
    private readonly Dictionary<string, Entry> _cache = new(StringComparer.Ordinal);

    /// <summary>Initializes a new instance of the <see cref="OtKeyStore"/> class.</summary>
    /// <param name="fetch">Returns the JWKS JSON text for a URL.</param>
    /// <param name="now">Clock (tests).</param>
    public OtKeyStore(Func<string, CancellationToken, Task<string>> fetch, Func<DateTimeOffset>? now = null)
    {
        _fetch = fetch;
        _now = now ?? (() => DateTimeOffset.UtcNow);
    }

    /// <summary>Gets the number of network fetches made so far (tests).</summary>
    public int Fetches { get; private set; }

    /// <summary>Finds the public key for <paramref name="kid"/>.</summary>
    /// <param name="jwksUrl">JWKS URL.</param>
    /// <param name="kid">Key id from the token header.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>The 32-byte raw Ed25519 public key, or null if unknown.</returns>
    public async Task<byte[]?> GetKeyAsync(string jwksUrl, string kid, CancellationToken ct)
    {
        var now = _now();
        Entry? e;
        lock (_gate)
        {
            _cache.TryGetValue(jwksUrl, out e);
            if (e is not null && e.Keys.TryGetValue(kid, out var k) && now - e.FetchedAt < Ttl)
            {
                return k;
            }

            if (e is not null && now - e.AttemptedAt < MinRefetch)
            {
                return e.Keys.TryGetValue(kid, out var stale) ? stale : null;
            }

            // Claim the refetch slot before the network call so concurrent callers cannot exceed one fetch per minute.
            _cache[jwksUrl] = e = (e ?? new Entry()) with { AttemptedAt = now };
        }

        Dictionary<string, byte[]>? keys = null;
        try
        {
            Fetches++;
            keys = Parse(await _fetch(jwksUrl, ct).ConfigureAwait(false));
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or InvalidDataException or TaskCanceledException or IOException)
        {
        }

        lock (_gate)
        {
            if (keys is not null)
            {
                _cache[jwksUrl] = new Entry { Keys = keys, FetchedAt = now, AttemptedAt = now };
                return keys.TryGetValue(kid, out var fresh) ? fresh : null;
            }

            return e.Keys.TryGetValue(kid, out var stale) ? stale : null; // fetch failed: keep serving what was trusted before
        }
    }

    private static Dictionary<string, byte[]> Parse(string json)
    {
        if (json.Length > 65536)
        {
            throw new InvalidDataException("jwks too large");
        }

        using var doc = JsonDocument.Parse(json);
        var result = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        if (!doc.RootElement.TryGetProperty("keys", out var keys) || keys.ValueKind != JsonValueKind.Array)
        {
            throw new InvalidDataException("no keys");
        }

        foreach (var k in keys.EnumerateArray())
        {
            if (result.Count >= MaxKeys)
            {
                break;
            }

            string? S(string n) => k.ValueKind == JsonValueKind.Object && k.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            if (S("kty") != "OKP" || S("crv") != "Ed25519" || (S("alg") is { } a && a != "EdDSA") || (S("use") is { } u && u != "sig"))
            {
                continue;
            }

            var kid = S("kid");
            var x = B64Url.Decode(S("x"));
            if (!string.IsNullOrEmpty(kid) && x is { Length: 32 })
            {
                result[kid] = x;
            }
        }

        return result;
    }

    private sealed record Entry
    {
        public Dictionary<string, byte[]> Keys { get; init; } = new();

        public DateTimeOffset FetchedAt { get; init; } = DateTimeOffset.MinValue;

        public DateTimeOffset AttemptedAt { get; init; } = DateTimeOffset.MinValue;
    }
}

/// <summary>A verified token: its claims (a detached copy).</summary>
/// <param name="Payload">The payload object.</param>
/// <param name="Header">The header object.</param>
public sealed record OtToken(JsonElement Payload, JsonElement Header)
{
    /// <summary>Reads a string claim.</summary>
    /// <param name="name">Claim name.</param>
    /// <returns>The value, or null.</returns>
    public string? Str(string name) => Payload.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
}

/// <summary>
/// Verifies EdDSA JWTs issued by Optimistic Tanuki. Shared by the sign-in (access token, <c>aud=statocyst</c>) and the pairing
/// assertion (<c>aud=statocyst-pair</c>, extra checks in <see cref="OtPairingVerifier"/>). EdDSA only: <c>alg: none</c>, HS256 and
/// anything else are refused before any key is looked at.
/// </summary>
public sealed class OtJwtVerifier
{
    /// <summary>Allowed clock skew on exp and iat.</summary>
    public static readonly TimeSpan Leeway = TimeSpan.FromSeconds(60);

    private const int MaxTokenLength = 4096;

    private readonly OtKeyStore _keys;
    private readonly Func<DateTimeOffset> _now;

    /// <summary>Initializes a new instance of the <see cref="OtJwtVerifier"/> class.</summary>
    /// <param name="keys">Key store.</param>
    /// <param name="now">Clock (tests).</param>
    public OtJwtVerifier(OtKeyStore keys, Func<DateTimeOffset>? now = null)
    {
        _keys = keys;
        _now = now ?? (() => DateTimeOffset.UtcNow);
    }

    /// <summary>Verifies signature, typ, iss, aud, exp and iat.</summary>
    /// <param name="token">Compact JWT.</param>
    /// <param name="jwksUrl">JWKS URL.</param>
    /// <param name="issuer">Required <c>iss</c>.</param>
    /// <param name="audience">Required audience (string or member of an array).</param>
    /// <param name="typ">Required header <c>typ</c>.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>The token.</returns>
    /// <exception cref="OtJwtException">The token is not acceptable.</exception>
    public async Task<OtToken> VerifyAsync(string token, string jwksUrl, string issuer, string audience, string typ, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(token) || token.Length > MaxTokenLength)
        {
            throw new OtJwtException("malformed");
        }

        var parts = token.Split('.');
        if (parts.Length != 3)
        {
            throw new OtJwtException("malformed");
        }

        var hdrBytes = B64Url.Decode(parts[0]);
        var payBytes = B64Url.Decode(parts[1]);
        var sig = B64Url.Decode(parts[2]);
        if (hdrBytes is null || payBytes is null || sig is not { Length: 64 })
        {
            throw new OtJwtException("malformed");
        }

        JsonElement header, payload;
        try
        {
            using var h = JsonDocument.Parse(hdrBytes);
            using var p = JsonDocument.Parse(payBytes);
            header = h.RootElement.Clone();
            payload = p.RootElement.Clone();
        }
        catch (JsonException)
        {
            throw new OtJwtException("malformed");
        }

        if (header.ValueKind != JsonValueKind.Object || payload.ValueKind != JsonValueKind.Object)
        {
            throw new OtJwtException("malformed");
        }

        string? H(string n) => header.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        if (H("alg") != "EdDSA")
        {
            throw new OtJwtException("alg");
        }

        if (H("typ") != typ)
        {
            throw new OtJwtException("typ");
        }

        var kid = H("kid");
        if (string.IsNullOrEmpty(kid) || kid.Length > 128)
        {
            throw new OtJwtException("kid");
        }

        var pub = await _keys.GetKeyAsync(jwksUrl, kid, ct).ConfigureAwait(false) ?? throw new OtJwtException("unknown_kid");
        var signer = new Ed25519Signer();
        signer.Init(false, new Ed25519PublicKeyParameters(pub, 0));
        var signingInput = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
        signer.BlockUpdate(signingInput, 0, signingInput.Length);
        if (!signer.VerifySignature(sig))
        {
            throw new OtJwtException("signature");
        }

        var tok = new OtToken(payload, header);
        if (tok.Str("iss") != issuer)
        {
            throw new OtJwtException("iss");
        }

        if (!HasAudience(payload, audience))
        {
            throw new OtJwtException("aud");
        }

        var now = _now().ToUnixTimeSeconds();
        if (!Num(payload, "exp", out var exp) || !Num(payload, "iat", out var iat))
        {
            throw new OtJwtException("times");
        }

        if (exp + (long)Leeway.TotalSeconds < now)
        {
            throw new OtJwtException("expired");
        }

        if (iat - (long)Leeway.TotalSeconds > now)
        {
            throw new OtJwtException("iat_future");
        }

        return tok;
    }

    private static bool HasAudience(JsonElement payload, string audience)
    {
        if (!payload.TryGetProperty("aud", out var a))
        {
            return false;
        }

        return a.ValueKind switch
        {
            JsonValueKind.String => a.GetString() == audience,
            JsonValueKind.Array => a.EnumerateArray().Any(x => x.ValueKind == JsonValueKind.String && x.GetString() == audience),
            _ => false,
        };
    }

    private static bool Num(JsonElement payload, string name, out long value)
    {
        value = 0;
        if (!payload.TryGetProperty(name, out var v) || v.ValueKind != JsonValueKind.Number)
        {
            return false;
        }

        if (v.TryGetInt64(out value))
        {
            return true;
        }

        if (v.TryGetDouble(out var d) && d is > 0 and < 1e12)
        {
            value = (long)d;
            return true;
        }

        return false;
    }
}
