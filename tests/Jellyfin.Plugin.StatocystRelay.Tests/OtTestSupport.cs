using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Jellyfin.Plugin.StatocystRelay.Ot;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Jellyfin.Plugin.StatocystRelay.Tests;

/// <summary>An OT signing key plus helpers to mint tokens and serve its JWKS.</summary>
internal sealed class OtKey
{
    private readonly Ed25519PrivateKeyParameters _priv;

    public OtKey(string kid)
    {
        Kid = kid;
        _priv = new Ed25519PrivateKeyParameters(new Org.BouncyCastle.Security.SecureRandom());
    }

    public string Kid { get; }

    public byte[] Public => _priv.GeneratePublicKey().GetEncoded();

    public object Jwk => new { kty = "OKP", crv = "Ed25519", x = B64Url.Encode(Public), kid = Kid, alg = "EdDSA", use = "sig" };

    public static string Jwks(params OtKey[] keys) => JsonSerializer.Serialize(new { keys = keys.Select(k => k.Jwk).ToArray() });

    public string Sign(object header, object payload, bool corrupt = false)
    {
        var h = B64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(header));
        var p = B64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(payload));
        var signer = new Ed25519Signer();
        signer.Init(true, _priv);
        var input = Encoding.ASCII.GetBytes(h + "." + p);
        signer.BlockUpdate(input, 0, input.Length);
        var sig = signer.GenerateSignature();
        if (corrupt)
        {
            sig[10] ^= 1;
        }

        return h + "." + p + "." + B64Url.Encode(sig);
    }
}

internal static class OtTokens
{
    public const string Issuer = "https://ot.example.test";
    public const string Jwks = "https://ot.example.test/api/oauth/jwks.json";
    public const string Sub = "user-42";
    public const string Tunnel = "abcde12345";

    public static readonly DateTimeOffset Now = new(2026, 12, 6, 12, 0, 0, TimeSpan.Zero);

    public static object Header(OtKey k, string alg = "EdDSA", string typ = "statocyst-pair+jwt") => new { alg, typ, kid = k.Kid };

    public static Dictionary<string, object?> Pairing(byte[] exporter, string? sub = null, string? connector = null, string aud = "statocyst-pair", long? exp = null, string? jti = null, long? iat = null)
    {
        var now = Now.ToUnixTimeSeconds();
        return new()
        {
            ["iss"] = Issuer,
            ["aud"] = aud,
            ["sub"] = sub ?? Sub,
            ["connector_id"] = connector ?? Tunnel,
            ["cnf"] = new Dictionary<string, string> { ["tls-exporter"] = B64Url.Encode(exporter) },
            ["iat"] = iat ?? now,
            ["exp"] = exp ?? now + 120,
            ["jti"] = jti ?? Guid.NewGuid().ToString("N"),
        };
    }

    public static Dictionary<string, object?> Access(string? sub = null, string aud = "statocyst", string? email = "me@example.test")
    {
        var now = Now.ToUnixTimeSeconds();
        return new() { ["iss"] = Issuer, ["aud"] = aud, ["sub"] = sub ?? Sub, ["iat"] = now, ["exp"] = now + 900, ["jti"] = Guid.NewGuid().ToString("N"), ["client_id"] = "statocyst", ["email"] = email };
    }
}

internal sealed class FakeHandler : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, string, HttpResponseMessage> _fn;

    public FakeHandler(Func<HttpRequestMessage, string, HttpResponseMessage> fn) => _fn = fn;

    public List<(string Url, string Body)> Requests { get; } = new();

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var body = request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(ct);
        Requests.Add((request.RequestUri!.ToString(), body));
        return _fn(request, body);
    }

    public static HttpResponseMessage Json(int status, object body) =>
        new((System.Net.HttpStatusCode)status) { Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json") };
}
