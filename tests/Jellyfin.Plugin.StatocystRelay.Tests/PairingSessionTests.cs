using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Jellyfin.Plugin.StatocystRelay.Devices;
using Jellyfin.Plugin.StatocystRelay.Pairing;
using Xunit;

namespace Jellyfin.Plugin.StatocystRelay.Tests;

public sealed class PairingSessionTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sr-" + Guid.NewGuid().ToString("N"));
    private readonly PairingCodeManager _codes = new();
    private readonly DeviceCa _ca;
    private readonly DeviceRegistry _devices;
    private readonly byte[] _pluginId = RandomNumberGenerator.GetBytes(32);
    private readonly byte[] _exporter = RandomNumberGenerator.GetBytes(32);

    public PairingSessionTests()
    {
        _ca = DeviceCa.Open(_dir);
        _devices = DeviceRegistry.Open(_dir);
    }

    public void Dispose() => Directory.Delete(_dir, true);

    private static byte[] Csr(ECDsa key, string cn = "x") => new CertificateRequest("CN=" + cn, key, HashAlgorithmName.SHA256).CreateSigningRequest();

    private static byte[] KeyHash(ECDsa key) => SHA256.HashData(key.ExportSubjectPublicKeyInfo());

    private static byte[] EnrollMsg(string name, byte[] csr) =>
        Cpace.Cat(new byte[] { 5 }, JsonSerializer.SerializeToUtf8Bytes(new { name, csr = Convert.ToBase64String(csr) }));

    /// <summary>Plays the app against a session; returns the outcome and the final server message (type, json).</summary>
    private async Task<(PairingOutcome Outcome, byte[]? Last)> RunAsync(string secretOrNull, byte[]? clientExporter, ECDsa deviceKey, byte[]? csrFor = null, PairingCode? code = null, bool attacker = false)
    {
        code ??= _codes.Current;
        var secret = secretOrNull ?? code.Secret;
        var (server, client) = DuplexStream.CreatePair();
        var session = new PairingSession(_codes, _ca, _devices, _pluginId);
        var run = Task.Run(() => session.RunAsync(server, _exporter, CancellationToken.None));
        var ini = new TestInitiator(secret, clientExporter ?? _exporter, Cpace.SidFor(code.Lookup), KeyHash(deviceKey));
        await Frames.WriteAsync(client, ini.Msg1());
        var m2 = await Frames.ReadAsync(client);
        byte[]? last = m2;
        if (m2[0] == 2)
        {
            try
            {
                var (m3, pin) = ini.OnMsg2(m2);
                Assert.Equal(_pluginId, pin);
                await Frames.WriteAsync(client, m3);
                last = await Frames.ReadAsync(client);
                if (last[0] == 4 && last[1] == 0)
                {
                    await Frames.WriteAsync(client, EnrollMsg("Test phone", csrFor ?? Csr(deviceKey)));
                    last = await Frames.ReadAsync(client);
                }
            }
            catch (CryptographicException)
            {
                if (attacker)
                {
                    await Frames.WriteAsync(client, ini.Msg3Unchecked(m2));
                    last = await Frames.ReadAsync(client);
                }
                else
                {
                    client.Dispose(); // an honest app aborts
                    last = null;
                }
            }
        }

        var outcome = await run.WaitAsync(TimeSpan.FromSeconds(20));
        return (outcome, last);
    }

    [Fact]
    public async Task HappyPathIssuesDeviceCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (outcome, last) = await RunAsync(null, null, key);
        Assert.Equal(PairingOutcome.Paired, outcome);
        Assert.Equal(6, last![0]);
        var j = JsonDocument.Parse(last.AsMemory(1)).RootElement;
        var cert = X509CertificateLoaderCompat(Convert.FromBase64String(j.GetProperty("deviceCert").GetString()!));
        Assert.Equal(j.GetProperty("deviceId").GetString(), cert.GetNameInfo(X509NameType.SimpleName, false));
        Assert.True(_ca.ValidateChain(cert));
        Assert.Equal(Cpace.Hex(_pluginId), j.GetProperty("pluginSpkiSha256").GetString());
        var dev = Assert.Single(_devices.List());
        Assert.Equal("Test phone", dev.Name);
        Assert.Equal(Cpace.Hex(KeyHash(key)), dev.SpkiSha256);
    }

    [Fact]
    public async Task CodeIsSingleUse()
    {
        using var k1 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var k2 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var code = _codes.Current;
        var secret = code.Secret;
        Assert.Equal(PairingOutcome.Paired, (await RunAsync(null, null, k1, code: code)).Outcome);
        // replaying the old code now runs against a fresh code: confirmation fails
        var (o, _) = await RunAsync(secret, null, k2, code: code, attacker: true);
        Assert.Equal(PairingOutcome.ConfirmationFailed, o);
        Assert.Single(_devices.List());
    }

    [Fact]
    public async Task WrongSecretFailsAndFiveAttemptsRotateTheCode()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var code = _codes.Current;
        var good = code.Secret;
        var wrong = good == "AAAAAA" ? "BBBBBB" : "AAAAAA";
        for (int i = 0; i < 5; i++)
        {
            var (o, last) = await RunAsync(wrong, null, key, code: code, attacker: true);
            Assert.Equal(PairingOutcome.ConfirmationFailed, o);
            Assert.Equal(new byte[] { 4, PairingSession.StatusConfirmationFailed }, last);
        }

        Assert.Equal(PairingCode.CodeState.Locked, code.State);
        Assert.NotEqual(code.Display, _codes.Current.Display);
        // lockout starts a cooldown: even the right secret is refused outright, and rotation gives no fresh budget
        var (o6, _) = await RunAsync(good, null, key, code: code, attacker: true);
        Assert.Equal(PairingOutcome.Refused, o6);
        Assert.Empty(_devices.List());
    }

    [Fact]
    public async Task ChannelBindingMismatchFails()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (o, _) = await RunAsync(null, RandomNumberGenerator.GetBytes(32), key, attacker: true);
        Assert.Equal(PairingOutcome.ConfirmationFailed, o);
        Assert.Empty(_devices.List());
    }

    [Fact]
    public async Task HonestAppAbortsOnBadResponderTagAndStillSpendsAnAttempt()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var code = _codes.Current;
        var (o, last) = await RunAsync(null, RandomNumberGenerator.GetBytes(32), key, code: code);
        Assert.Equal(PairingOutcome.Aborted, o);
        Assert.Null(last);
        Assert.Equal(1, code.Attempts);
    }

    [Fact]
    public async Task CsrForADifferentKeyIsRejected()
    {
        using var authenticated = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (o, last) = await RunAsync(null, null, authenticated, csrFor: Csr(other));
        Assert.Equal(PairingOutcome.EnrollmentFailed, o);
        Assert.Equal(7, last![0]);
        Assert.Equal("csr_key_mismatch", JsonDocument.Parse(last.AsMemory(1)).RootElement.GetProperty("code").GetString());
        Assert.Empty(_devices.List());
    }

    [Fact]
    public async Task NonP256CsrIsRejected()
    {
        using var rsa = RSA.Create(2048);
        var csr = new CertificateRequest("CN=x", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSigningRequest();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (o, last) = await RunAsync(null, null, key, csrFor: csr);
        Assert.Equal(PairingOutcome.EnrollmentFailed, o);
        Assert.Equal("csr_key_unsupported", JsonDocument.Parse(last.AsMemory(1)).RootElement.GetProperty("code").GetString());
    }

    [Fact]
    public async Task GarbageCsrIsRejected()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var (o, last) = await RunAsync(null, null, key, csrFor: new byte[] { 1, 2, 3 });
        Assert.Equal(PairingOutcome.EnrollmentFailed, o);
        Assert.Equal("csr_invalid", JsonDocument.Parse(last.AsMemory(1)).RootElement.GetProperty("code").GetString());
    }

    [Fact]
    public async Task MalformedFirstMessageIsAProtocolError()
    {
        var (server, client) = DuplexStream.CreatePair();
        var run = new PairingSession(_codes, _ca, _devices, _pluginId).RunAsync(server, _exporter, CancellationToken.None);
        await Frames.WriteAsync(client, new byte[] { 9, 9, 9 });
        Assert.Equal(new byte[] { 4, PairingSession.StatusProtocolError }, await Frames.ReadAsync(client));
        Assert.Equal(PairingOutcome.ProtocolError, await run);
    }

    private static X509Certificate2 X509CertificateLoaderCompat(byte[] der) =>
#if NET9_0_OR_GREATER
        X509CertificateLoader.LoadCertificate(der);
#else
        new X509Certificate2(der);
#endif
}
