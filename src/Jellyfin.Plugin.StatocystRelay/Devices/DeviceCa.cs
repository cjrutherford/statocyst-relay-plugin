using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Jellyfin.Plugin.StatocystRelay.Devices;

/// <summary>A freshly issued device certificate.</summary>
/// <param name="CertDer">DER certificate.</param>
/// <param name="SerialHex">Serial number, hex.</param>
/// <param name="NotAfter">Expiry.</param>
public sealed record IssuedCert(byte[] CertDer, string SerialHex, DateTimeOffset NotAfter);

/// <summary>
/// The plugin's device CA (ECDSA P-256, persisted in the plugin data dir, created on first run). It signs 1-year
/// SAN-less client certificates (CN = device id, EKU clientAuth) and validates presented client certificates against
/// itself only; system roots are never consulted.
/// </summary>
public sealed class DeviceCa
{
    private const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";
    private const string P256Oid = "1.2.840.10045.3.1.7";

    private readonly ECDsa _key;
    private readonly X509Certificate2 _cert;

    private DeviceCa(ECDsa key, X509Certificate2 cert)
    {
        _key = key;
        _cert = cert;
    }

    /// <summary>Gets the CA certificate (DER) handed to devices so they can trust it for nothing else than this server.</summary>
    public byte[] CaCertDer => _cert.RawData;

    /// <summary>Opens (creating on first run) the CA in <paramref name="dir"/>.</summary>
    /// <param name="dir">Plugin data directory.</param>
    /// <returns>The CA.</returns>
    public static DeviceCa Open(string dir)
    {
        Directory.CreateDirectory(dir);
        var keyPath = Path.Combine(dir, "device-ca.key");
        var certPath = Path.Combine(dir, "device-ca.pem");
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        if (File.Exists(keyPath) && File.Exists(certPath))
        {
            key.ImportFromPem(File.ReadAllText(keyPath));
            var loaded = X509Certificate2.CreateFromPem(File.ReadAllText(certPath));
            return new DeviceCa(key, loaded);
        }

        var req = new CertificateRequest("CN=Statocyst Relay Device CA", key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        using var self = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(20));
        var cert = X509CertificateLoader_LoadDer(self.RawData);
        WriteSecret(keyPath, key.ExportPkcs8PrivateKeyPem());
        File.WriteAllText(certPath, PemEncoding.WriteString("CERTIFICATE", cert.RawData));
        return new DeviceCa(key, cert);
    }

    /// <summary>Computes the SHA-256 of a public key's SubjectPublicKeyInfo.</summary>
    /// <param name="key">Public key.</param>
    /// <returns>32 bytes.</returns>
    public static byte[] SpkiHash(PublicKey key) => SHA256.HashData(key.ExportSubjectPublicKeyInfo());

    /// <summary>Issues a client certificate for <paramref name="devicePublicKey"/>.</summary>
    /// <param name="devicePublicKey">The device's P-256 public key.</param>
    /// <param name="deviceId">Device id (becomes the CN).</param>
    /// <param name="lifetime">Validity (default one year).</param>
    /// <param name="notBefore">Start of validity (tests; default five minutes ago for clock skew).</param>
    /// <returns>The certificate.</returns>
    public IssuedCert Issue(PublicKey devicePublicKey, string deviceId, TimeSpan? lifetime = null, DateTimeOffset? notBefore = null)
    {
        var req = new CertificateRequest(new X500DistinguishedName("CN=" + deviceId), devicePublicKey, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(ClientAuthOid) }, false));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(devicePublicKey, false));
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7f;
        serial[0] |= 0x40; // positive, no leading zero octet
        var from = notBefore ?? DateTimeOffset.UtcNow.AddMinutes(-5);
        var notAfter = from + (lifetime ?? TimeSpan.FromDays(365)) + (notBefore is null ? TimeSpan.FromMinutes(5) : TimeSpan.Zero);
        using var cert = req.Create(_cert.SubjectName, X509SignatureGenerator.CreateForECDsa(_key), from, notAfter, serial);
        return new IssuedCert(cert.RawData, Convert.ToHexString(serial).ToLowerInvariant(), notAfter);
    }

    /// <summary>
    /// Validates a presented client certificate: chains to this CA only, clientAuth, within validity, exactly leaf plus CA.
    /// Revocation (the plugin's own list) is checked separately by the caller.
    /// </summary>
    /// <param name="leaf">Presented certificate.</param>
    /// <returns>True if it chains to the device CA.</returns>
    public bool ValidateChain(X509Certificate2 leaf)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(_cert);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ClientAuthOid));
        if (!chain.Build(leaf))
        {
            return false;
        }

        return chain.ChainElements.Count == 2 && chain.ChainElements[1].Certificate.RawData.AsSpan().SequenceEqual(_cert.RawData);
    }

    /// <summary>Checks that a public key is ECDSA on P-256.</summary>
    /// <param name="key">Public key.</param>
    /// <returns>True for P-256.</returns>
    public static bool IsP256(PublicKey key)
    {
        using var ec = key.GetECDsaPublicKey();
        if (ec is null)
        {
            return false;
        }

        return ec.ExportParameters(false).Curve.Oid.Value == P256Oid;
    }

    private static X509Certificate2 X509CertificateLoader_LoadDer(byte[] der) =>
#if NET9_0_OR_GREATER
        X509CertificateLoader.LoadCertificate(der);
#else
        new X509Certificate2(der);
#endif

    private static void WriteSecret(string path, string text)
    {
        File.WriteAllText(path, text);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }
}
