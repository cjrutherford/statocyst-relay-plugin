using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Jellyfin.Plugin.StatocystRelay.Devices;
using Xunit;

namespace Jellyfin.Plugin.StatocystRelay.Tests;

public sealed class DeviceTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "sr-" + Guid.NewGuid().ToString("N"));

    public void Dispose() => Directory.Delete(_dir, true);

    private static PublicKey NewKey(out ECDsa key)
    {
        key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new CertificateRequest("CN=x", key, HashAlgorithmName.SHA256).PublicKey;
    }

    private static X509Certificate2 Load(byte[] der) =>
#if NET9_0_OR_GREATER
        X509CertificateLoader.LoadCertificate(der);
#else
        new X509Certificate2(der);
#endif

    [Fact]
    public void CaIsCreatedOnceAndPersisted()
    {
        var a = DeviceCa.Open(_dir);
        var b = DeviceCa.Open(_dir);
        Assert.Equal(a.CaCertDer, b.CaCertDer);
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(_dir, "device-ca.key")));
        }
    }

    [Fact]
    public void IssuedCertificateShape()
    {
        var ca = DeviceCa.Open(_dir);
        var pk = NewKey(out var key);
        using var _ = key;
        var issued = ca.Issue(pk, "dev123");
        var other = ca.Issue(pk, "dev123");
        Assert.NotEqual(issued.SerialHex, other.SerialHex);
        var cert = Load(issued.CertDer);
        Assert.Equal("CN=dev123", cert.Subject);
        Assert.DoesNotContain(cert.Extensions, e => e.Oid?.Value == "2.5.29.17"); // no SAN
        var eku = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single();
        Assert.Equal("1.3.6.1.5.5.7.3.2", Assert.Single(eku.EnhancedKeyUsages.Cast<Oid>()).Value);
        Assert.False(cert.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority);
        Assert.InRange((cert.NotAfter - DateTime.UtcNow).TotalDays, 364, 366);
        Assert.True(ca.ValidateChain(cert));
        Assert.Equal(DeviceCa.SpkiHash(pk), SHA256.HashData(cert.PublicKey.ExportSubjectPublicKeyInfo()));
    }

    [Fact]
    public void ForeignAndSelfSignedCertificatesAreRejected()
    {
        var ca = DeviceCa.Open(_dir);
        var other = DeviceCa.Open(Path.Combine(_dir, "other"));
        var pk = NewKey(out var key);
        using var _ = key;
        Assert.False(ca.ValidateChain(Load(other.Issue(pk, "evil").CertDer)));
        var req = new CertificateRequest("CN=self", key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
        using var self = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        Assert.False(ca.ValidateChain(self));
        Assert.False(ca.ValidateChain(Load(ca.CaCertDer))); // the CA itself is not a client cert
    }

    [Fact]
    public void ExpiredCertificateIsRejected()
    {
        var ca = DeviceCa.Open(_dir);
        var pk = NewKey(out var key);
        using var _ = key;
        Assert.False(ca.ValidateChain(Load(ca.Issue(pk, "old", TimeSpan.FromDays(1), DateTimeOffset.UtcNow.AddDays(-2)).CertDer)));
    }

    [Fact]
    public void RevocationIsImmediatePersistentAndClosesLiveConnections()
    {
        var reg = DeviceRegistry.Open(_dir);
        reg.Add(new DeviceRecord { Id = "d1", Name = "Phone", SpkiSha256 = "aa", PairedAt = DateTimeOffset.UtcNow });
        reg.Add(new DeviceRecord { Id = "d2", Name = "Laptop", SpkiSha256 = "bb", PairedAt = DateTimeOffset.UtcNow });
        using var c1 = new CancellationTokenSource();
        using var c2 = new CancellationTokenSource();
        using var other = new CancellationTokenSource();
        using var r1 = reg.Register("d1", c1);
        using var r2 = reg.Register("d1", c2);
        using var r3 = reg.Register("d2", other);
        Assert.Equal(2, reg.LiveConnections("d1"));
        Assert.NotNull(reg.FindActive("aa"));

        Assert.True(reg.Revoke("d1"));
        Assert.True(c1.IsCancellationRequested && c2.IsCancellationRequested);
        Assert.False(other.IsCancellationRequested);
        Assert.Null(reg.FindActive("aa"));
        Assert.True(reg.IsRevoked("aa"));
        Assert.False(reg.Revoke("d1"));
        Assert.Equal("d2", Assert.Single(reg.List()).Id);

        var again = DeviceRegistry.Open(_dir); // survives restart
        Assert.Null(again.FindActive("aa"));
        Assert.True(again.IsRevoked("aa"));
        Assert.NotNull(again.FindActive("bb"));
    }

    [Fact]
    public void TouchRecordsLastSeen()
    {
        var reg = DeviceRegistry.Open(_dir);
        reg.Add(new DeviceRecord { Id = "d1", Name = "P", SpkiSha256 = "aa" });
        Assert.Null(reg.List()[0].LastSeen);
        reg.Touch("d1");
        Assert.NotNull(reg.List()[0].LastSeen);
    }
}
