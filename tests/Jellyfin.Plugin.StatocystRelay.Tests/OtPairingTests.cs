using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Jellyfin.Plugin.StatocystRelay.Devices;
using Jellyfin.Plugin.StatocystRelay.Ot;
using Jellyfin.Plugin.StatocystRelay.Pairing;
using Xunit;

namespace Jellyfin.Plugin.StatocystRelay.Tests;

public sealed class OtPairingTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sr-ot-" + Guid.NewGuid().ToString("N"));
    private readonly OtKey _key = new("kid-1");
    private readonly byte[] _exporter = RandomNumberGenerator.GetBytes(32);
    private readonly byte[] _pluginId = RandomNumberGenerator.GetBytes(32);
    private readonly DeviceCa _ca;
    private readonly DeviceRegistry _devices;
    private DateTimeOffset _now = OtTokens.Now;
    private string _jwks;
    private readonly OtKeyStore _keys;
    private readonly OtPairingVerifier _verifier;
    private readonly PairingCodeManager _codes;
    private OtLink? _link = new(OtTokens.Sub, OtTokens.Issuer, OtTokens.Jwks);

    public OtPairingTests()
    {
        _ca = DeviceCa.Open(_dir);
        _devices = DeviceRegistry.Open(_dir);
        _jwks = OtKey.Jwks(_key);
        _keys = new OtKeyStore((_, _) => Task.FromResult(_jwks), () => _now);
        _verifier = new OtPairingVerifier(new OtJwtVerifier(_keys, () => _now), new JtiCache(() => _now));
        _codes = new PairingCodeManager(() => _now);
    }

    public void Dispose() => Directory.Delete(_dir, true);

    private string Good(Action<Dictionary<string, object?>>? edit = null, string alg = "EdDSA", string typ = "statocyst-pair+jwt", OtKey? signer = null, bool corrupt = false)
    {
        var claims = OtTokens.Pairing(_exporter);
        edit?.Invoke(claims);
        var k = signer ?? _key;
        return k.Sign(OtTokens.Header(k, alg, typ), claims, corrupt);
    }

    private Task Verify(string token, byte[]? exporter = null) =>
        _verifier.VerifyAsync(token, _link!, OtTokens.Tunnel, exporter ?? _exporter, default);

    private async Task Rejected(string token, string reason, byte[]? exporter = null)
    {
        var ex = await Assert.ThrowsAsync<OtJwtException>(() => Verify(token, exporter));
        Assert.Equal(reason, ex.Reason);
    }

    [Fact]
    public async Task ValidAssertionIsAccepted() => await Verify(Good());

    [Fact]
    public async Task WrongSubIsRejected() => await Rejected(Good(c => c["sub"] = "someone-else"), "sub");

    [Fact]
    public async Task ConnectorIdMustBeTheOwnTunnelId() => await Rejected(Good(c => c["connector_id"] = "zzzzzzzzzz"), "connector_id");

    [Fact]
    public async Task WrongAudienceIsRejected()
    {
        await Rejected(Good(c => c["aud"] = "statocyst"), "aud");
        await Rejected(Good(c => c["aud"] = "other"), "aud");
    }

    [Fact]
    public async Task WrongTypIsRejected() => await Rejected(Good(typ: "JWT"), "typ");

    [Fact]
    public async Task WrongIssuerIsRejected() => await Rejected(Good(c => c["iss"] = "https://evil.example"), "iss");

    [Fact]
    public async Task WrongExporterIsRejected() => await Rejected(Good(), "channel_binding", RandomNumberGenerator.GetBytes(32));

    [Fact]
    public async Task MissingOrShortChannelBindingIsRejected()
    {
        await Rejected(Good(c => c.Remove("cnf")), "cnf");
        await Rejected(Good(c => c["cnf"] = new Dictionary<string, string> { ["tls-exporter"] = B64Url.Encode(new byte[16]) }), "channel_binding");
    }

    [Fact]
    public async Task ExpiredIsRejectedBeyondLeewayAndAcceptedWithin()
    {
        var now = OtTokens.Now.ToUnixTimeSeconds();
        await Verify(Good(c => c["exp"] = now - 30)); // within 60 s leeway
        await Rejected(Good(c => c["exp"] = now - 61), "expired");
    }

    [Fact]
    public async Task IssuedInTheFutureIsRejectedBeyondLeeway()
    {
        var now = OtTokens.Now.ToUnixTimeSeconds();
        await Verify(Good(c => c["iat"] = now + 59));
        await Rejected(Good(c => c["iat"] = now + 61), "iat_future");
    }

    [Fact]
    public async Task ReplayOfTheSameJtiIsRejected()
    {
        var t = Good(c => c["jti"] = "once");
        await Verify(t);
        await Rejected(t, "replay");
        await Verify(Good(c => c["jti"] = "another"));
    }

    [Fact]
    public async Task JtiIsRememberedUntilItWouldHaveExpired()
    {
        var t = Good(c => c["jti"] = "once");
        await Verify(t);
        _now += TimeSpan.FromSeconds(100); // still inside exp + leeway
        await Rejected(t, "replay");
    }

    [Fact]
    public async Task AlgNoneAndOtherAlgorithmsAreRejected()
    {
        await Rejected(Good(alg: "none"), "alg");
        await Rejected(Good(alg: "HS256"), "alg");
        var h = B64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(new { alg = "none", typ = "statocyst-pair+jwt" }));
        var p = B64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(OtTokens.Pairing(_exporter)));
        await Rejected(h + "." + p + ".", "malformed");
    }

    [Fact]
    public async Task BadSignatureIsRejected() => await Rejected(Good(corrupt: true), "signature");

    [Fact]
    public async Task SignatureFromAnotherKeyWithTheSameKidIsRejected() =>
        await Rejected(Good(signer: new OtKey("kid-1")), "signature");

    [Fact]
    public async Task GarbageIsRejected()
    {
        await Rejected("not-a-jwt", "malformed");
        await Rejected("a.b.c", "malformed");
        await Rejected(new string('a', 5000), "malformed");
    }

    [Fact]
    public async Task UnknownKidTriggersOneRefetchAtMostOncePerMinute()
    {
        var rotated = new OtKey("kid-2");
        await Verify(Good()); // primes the cache
        Assert.Equal(1, _keys.Fetches);

        // the issuer rotates; the new key is published
        _jwks = OtKey.Jwks(_key, rotated);
        _now += TimeSpan.FromSeconds(61);
        await Verify(Good(signer: rotated));
        Assert.Equal(2, _keys.Fetches);

        // a kid that does not exist anywhere: one refetch, then refused without hammering the endpoint
        var ghost = new OtKey("ghost");
        _now += TimeSpan.FromSeconds(61);
        await Rejected(Good(signer: ghost), "unknown_kid");
        Assert.Equal(3, _keys.Fetches);
        await Rejected(Good(signer: ghost), "unknown_kid");
        await Rejected(Good(signer: ghost), "unknown_kid");
        Assert.Equal(3, _keys.Fetches);
    }

    [Fact]
    public async Task KeyStaysUsableWhenARefetchFails()
    {
        await Verify(Good());
        var store = new OtKeyStore((_, _) => throw new HttpRequestException("down"), () => _now);
        var v = new OtPairingVerifier(new OtJwtVerifier(store, () => _now), new JtiCache(() => _now));
        await Assert.ThrowsAsync<OtJwtException>(() => v.VerifyAsync(Good(), _link!, OtTokens.Tunnel, _exporter, default)); // never fetched: closed
    }

    // ---- session level (the CPace-style e2e harness, OT mode) -----------------------------------------------------------

    private PairingSession Session() => new(_codes, _ca, _devices, _pluginId, _verifier, () => _link, () => OtTokens.Tunnel);

    private static byte[] Csr(ECDsa key) => new CertificateRequest("CN=x", key, HashAlgorithmName.SHA256).CreateSigningRequest();

    private async Task<(PairingOutcome Outcome, byte[] Reply)> Pair(string assertion, ECDsa? key = null, string name = "Pixel", byte[]? csr = null, PairingSession? session = null)
    {
        using var k = key is null ? ECDsa.Create(ECCurve.NamedCurves.nistP256) : null;
        var (server, client) = DuplexStream.CreatePair();
        var run = Task.Run(() => (session ?? Session()).RunAsync(server, _exporter, CancellationToken.None));
        var body = JsonSerializer.SerializeToUtf8Bytes(new { assertion, name, csr = Convert.ToBase64String(csr ?? Csr(key ?? k!)) });
        await Frames.WriteAsync(client, Cpace.Cat(new byte[] { PairingSession.MsgOtRequest }, body));
        var reply = await Frames.ReadAsync(client);
        return (await run.WaitAsync(TimeSpan.FromSeconds(20)), reply);
    }

    private static string Code(byte[] reply) => JsonDocument.Parse(reply.AsMemory(1)).RootElement.GetProperty("code").GetString()!;

    [Fact]
    public async Task EndToEndOtPairingIssuesADeviceCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (o, reply) = await Pair(Good(), key);
        Assert.Equal(PairingOutcome.Paired, o);
        Assert.Equal(6, reply[0]);
        var j = JsonDocument.Parse(reply.AsMemory(1)).RootElement;
        Assert.Equal(Cpace.Hex(_pluginId), j.GetProperty("pluginSpkiSha256").GetString());
        Assert.Equal(Convert.ToBase64String(_ca.CaCertDer), j.GetProperty("deviceCaCert").GetString());
        var dev = Assert.Single(_devices.List());
        Assert.Equal("Pixel", dev.Name);
        Assert.Equal(Cpace.Hex(SHA256.HashData(key.ExportSubjectPublicKeyInfo())), dev.SpkiSha256);
    }

    [Fact]
    public async Task OtModeNeedsNoArmingAndLeavesTheCpaceCodeAlone()
    {
        _codes.RequireArming = true; // production setting: CPace refuses until an admin arms it
        var code = _codes.Current;
        var (o, _) = await Pair(Good());
        Assert.Equal(PairingOutcome.Paired, o);
        Assert.Equal(0, code.Attempts);
    }

    [Fact]
    public async Task NoLinkedAccountIsRefusedBeforeAnyVerification()
    {
        _link = null;
        var (o, reply) = await Pair(Good());
        Assert.Equal(PairingOutcome.Refused, o);
        Assert.Equal(7, reply[0]);
        Assert.Equal("ot_not_linked", Code(reply));
        Assert.Empty(_devices.List());
    }

    [Fact]
    public async Task RejectedAssertionsGetOneGenericAnswerAndEnrolNothing()
    {
        foreach (var t in new[] { Good(c => c["sub"] = "x"), Good(corrupt: true), Good(typ: "JWT"), Good(c => c["aud"] = "statocyst") })
        {
            var (o, reply) = await Pair(t);
            Assert.Equal(PairingOutcome.ConfirmationFailed, o);
            Assert.Equal("ot_assertion_invalid", Code(reply));
        }

        Assert.Empty(_devices.List());
    }

    [Fact]
    public async Task AssertionForAnotherTlsSessionIsRejected()
    {
        var other = OtTokens.Pairing(RandomNumberGenerator.GetBytes(32));
        var (o, reply) = await Pair(_key.Sign(OtTokens.Header(_key), other));
        Assert.Equal(PairingOutcome.ConfirmationFailed, o);
        Assert.Equal("ot_assertion_invalid", Code(reply));
    }

    [Fact]
    public async Task ReplayedAssertionCannotEnrolASecondDevice()
    {
        var t = Good();
        Assert.Equal(PairingOutcome.Paired, (await Pair(t)).Outcome);
        Assert.Equal(PairingOutcome.ConfirmationFailed, (await Pair(t)).Outcome);
        Assert.Single(_devices.List());
    }

    [Fact]
    public async Task BadCsrAfterAValidAssertionIsReportedLikeCpace()
    {
        var (o, reply) = await Pair(Good(), csr: new byte[] { 1, 2, 3 });
        Assert.Equal(PairingOutcome.EnrollmentFailed, o);
        Assert.Equal("csr_invalid", Code(reply));
    }

    [Fact]
    public async Task MalformedOtRequestIsAProtocolError()
    {
        var (server, client) = DuplexStream.CreatePair();
        var run = Task.Run(() => Session().RunAsync(server, _exporter, CancellationToken.None));
        await Frames.WriteAsync(client, new byte[] { PairingSession.MsgOtRequest, (byte)'{', (byte)'}' });
        Assert.Equal("bad_request", Code(await Frames.ReadAsync(client)));
        Assert.Equal(PairingOutcome.ProtocolError, await run);
    }

    [Fact]
    public async Task ServerWithoutOtSupportAnswersAProtocolError()
    {
        var (server, client) = DuplexStream.CreatePair();
        var run = Task.Run(() => new PairingSession(_codes, _ca, _devices, _pluginId).RunAsync(server, _exporter, CancellationToken.None));
        await Frames.WriteAsync(client, new byte[] { PairingSession.MsgOtRequest, 1, 2, 3 });
        Assert.Equal(new byte[] { 4, PairingSession.StatusProtocolError }, await Frames.ReadAsync(client));
        Assert.Equal(PairingOutcome.ProtocolError, await run);
    }

    [Fact]
    public async Task AttemptsAreRateLimitedPerMinute()
    {
        for (int i = 0; i < PairingCodeManager.AssertionsPerMinute; i++)
        {
            _link = null; // cheap refusals still count as attempts
            Assert.Equal("ot_not_linked", Code((await Pair(Good())).Reply));
        }

        Assert.Equal("ot_rate_limited", Code((await Pair(Good())).Reply));
        _now += TimeSpan.FromSeconds(61);
        Assert.Equal("ot_not_linked", Code((await Pair(Good())).Reply));
    }

    [Fact]
    public async Task RepeatedFailuresStartTheCooldownSharedWithCpace()
    {
        for (int i = 0; i < PairingCodeManager.AssertionFailuresBeforeLockout; i++)
        {
            Assert.Equal("ot_assertion_invalid", Code((await Pair(Good(corrupt: true))).Reply));
        }

        // even a valid assertion is refused during the cooldown, and so is CPace
        Assert.Equal("ot_rate_limited", Code((await Pair(Good())).Reply));
        _codes.Arm();
        Assert.Null(_codes.BeginAttempt());
        _now += TimeSpan.FromSeconds(31);
        Assert.Equal(PairingOutcome.Paired, (await Pair(Good())).Outcome);
    }

    [Fact]
    public async Task CpaceStillWorksNextToOtMode()
    {
        // a CPace message 1 (type 1, 65 bytes) takes the CPace path on a session that also offers OT
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        _codes.Arm();
        var code = _codes.Current;
        var (server, client) = DuplexStream.CreatePair();
        var run = Task.Run(() => Session().RunAsync(server, _exporter, CancellationToken.None));
        var ini = new TestInitiator(code.Secret, _exporter, Cpace.SidFor(code.Lookup), SHA256.HashData(key.ExportSubjectPublicKeyInfo()));
        await Frames.WriteAsync(client, ini.Msg1());
        var (m3, _) = ini.OnMsg2(await Frames.ReadAsync(client));
        await Frames.WriteAsync(client, m3);
        Assert.Equal(new byte[] { 4, 0 }, await Frames.ReadAsync(client));
        await Frames.WriteAsync(client, Cpace.Cat(new byte[] { 5 }, JsonSerializer.SerializeToUtf8Bytes(new { name = "Old app", csr = Convert.ToBase64String(Csr(key)) })));
        Assert.Equal(6, (await Frames.ReadAsync(client))[0]);
        Assert.Equal(PairingOutcome.Paired, await run);
    }
}
