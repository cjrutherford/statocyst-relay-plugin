using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Jellyfin.Plugin.StatocystRelay;

/// <summary>
/// Owns the plugin's identity key (ECDSA P-256, persisted, mode 0600, never leaves the server) and the certificate
/// chain the control plane issued for it. Renewal re-uses the same key, so the SPKI (the app's pin) never changes.
/// </summary>
public sealed class CertStore
{
    /// <summary>Renewal happens at this fraction of the certificate lifetime.</summary>
    public const double RenewFraction = 2.0 / 3.0;

    private readonly string _dir;
    private readonly object _gate = new();
    private readonly ECDsa _key;
    private X509Certificate2? _leaf;
    private SslStreamCertificateContext? _ctx;
    private List<byte[]> _chainDer = new();
    private SslCertificateTrust? _clientTrust;
    private X509Certificate2Collection _intermediates = new();

    private CertStore(string dir, ECDsa key)
    {
        _dir = dir;
        _key = key;
    }

    /// <summary>
    /// Makes the TLS server name the device CA in its CertificateRequest ("acceptable CA names"). Browsers then offer only client
    /// certificates issued by that CA and stay silent for everyone else, so an unrelated certificate never triggers a picker on a share
    /// link. Only the CA's subject DN is sent; it is validated separately in the handshake callback, so this is a hint, not a gate.
    /// </summary>
    /// <param name="caDer">The device CA certificate (DER).</param>
    public void SetClientCa(byte[] caDer)
    {
        var col = new X509Certificate2Collection();
        col.Add(X509CertificateLoader_LoadDer(caDer));
        var trust = SslCertificateTrust.CreateForX509Collection(col, sendTrustInHandshake: true);
        lock (_gate)
        {
            _clientTrust = trust;
            if (_leaf is not null)
            {
                _ctx = SslStreamCertificateContext.Create(_leaf, _intermediates, offline: true, trust);
            }
        }
    }

    private static X509Certificate2 X509CertificateLoader_LoadDer(byte[] der) =>
#if NET9_0_OR_GREATER
        X509CertificateLoader.LoadCertificate(der);
#else
        new X509Certificate2(der);
#endif

    /// <summary>Gets the TLS context for new streams (null until a certificate has been installed).</summary>
    public SslStreamCertificateContext? Context
    {
        get { lock (_gate) { return _ctx; } }
    }

    /// <summary>Gets the DER certificates (leaf first) served on the pairing endpoint.</summary>
    public IReadOnlyList<byte[]> ChainDer
    {
        get { lock (_gate) { return _chainDer.ToList(); } }
    }

    /// <summary>Exports the identity private key as PKCS#8 (for the BouncyCastle pairing TLS server).</summary>
    /// <returns>PKCS#8 DER.</returns>
    public byte[] ExportPkcs8() => _key.ExportPkcs8PrivateKey();

    /// <summary>Returns the SHA-256 of the identity public key's SubjectPublicKeyInfo as raw bytes.</summary>
    /// <returns>32 bytes.</returns>
    public byte[] SpkiHash() => SHA256.HashData(_key.ExportSubjectPublicKeyInfo());

    /// <summary>Gets the DNS name of the leaf certificate (null without a certificate).</summary>
    public string? DnsName
    {
        get { lock (_gate) { return _leaf?.GetNameInfo(X509NameType.DnsName, false); } }
    }

    /// <summary>Gets the leaf certificate's NotBefore.</summary>
    public DateTimeOffset? NotBefore
    {
        get { lock (_gate) { return _leaf is null ? null : new DateTimeOffset(_leaf.NotBefore.ToUniversalTime()); } }
    }

    /// <summary>Gets the leaf certificate's NotAfter.</summary>
    public DateTimeOffset? NotAfter
    {
        get { lock (_gate) { return _leaf is null ? null : new DateTimeOffset(_leaf.NotAfter.ToUniversalTime()); } }
    }

    /// <summary>Gets the moment renewal is due (2/3 of the lifetime), or null if there is no certificate.</summary>
    public DateTimeOffset? RenewAt
    {
        get
        {
            var nb = NotBefore;
            var na = NotAfter;
            return nb is null || na is null ? null : nb + (na - nb) * RenewFraction;
        }
    }

    /// <summary>Opens (creating if needed) the store in <paramref name="dir"/> and loads any saved chain.</summary>
    public static CertStore Open(string dir)
    {
        SecretFile.EnsureDirectory(dir);
        var keyPath = Path.Combine(dir, "identity.key");
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        if (File.Exists(keyPath))
        {
            SecretFile.Tighten(keyPath);
            key.ImportFromPem(File.ReadAllText(keyPath));
        }
        else
        {
            SecretFile.CreateNew(keyPath, key.ExportPkcs8PrivateKeyPem());
        }

        var store = new CertStore(dir, key);
        var chain = Path.Combine(dir, "chain.pem");
        if (File.Exists(chain))
        {
            try
            {
                store.Install(File.ReadAllText(chain), persist: false);
            }
            catch (CryptographicException)
            {
                // unusable chain on disk: ignore, a new one will be requested
            }
        }

        return store;
    }

    /// <summary>Returns the SHA-256 of the identity public key's SubjectPublicKeyInfo, lower-case hex.</summary>
    public string SpkiSha256() => Convert.ToHexString(SHA256.HashData(_key.ExportSubjectPublicKeyInfo())).ToLowerInvariant();

    /// <summary>Builds a PEM CSR for <paramref name="host"/> signed with the identity key.</summary>
    public string CreateCsrPem(string host)
    {
        var req = new CertificateRequest("CN=" + host, _key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(host);
        req.CertificateExtensions.Add(san.Build());
        return PemEncoding.WriteString("CERTIFICATE REQUEST", req.CreateSigningRequest());
    }

    /// <summary>Installs a chain (leaf first) issued for our key. Throws if the leaf is not for the identity key.</summary>
    public void Install(string chainPem, bool persist = true)
    {
        var col = new X509Certificate2Collection();
        col.ImportFromPem(chainPem);
        var certs = col.Cast<X509Certificate2>().ToList();

        if (certs.Count == 0)
        {
            throw new CryptographicException("no certificate in chain (" + chainPem.Length + " chars)");
        }

        var leaf = certs[0];
        if (!leaf.GetPublicKey().AsSpan().SequenceEqual(SubjectPublicKey(_key.ExportParameters(false))))
        {
            throw new CryptographicException("issued certificate does not carry the identity key");
        }

        using var withKey = leaf.CopyWithPrivateKey(_key);
        var loaded = Pfx.Load(withKey.Export(X509ContentType.Pfx)); // persisted-key form that SslStream accepts everywhere
        var inter = new X509Certificate2Collection(certs.Skip(1).ToArray());
        SslCertificateTrust? trust;
        lock (_gate)
        {
            trust = _clientTrust;
        }

        var ctx = SslStreamCertificateContext.Create(loaded, inter, offline: true, trust);
        lock (_gate)
        {
            _leaf = loaded;
            _intermediates = inter;
            _ctx = ctx;
            _chainDer = certs.Select(c => c.RawData).ToList();
        }

        if (persist)
        {
            File.WriteAllText(Path.Combine(_dir, "chain.pem"), chainPem);
        }
    }

    // X9.63 uncompressed point, the form X509Certificate.GetPublicKey() returns for EC keys.
    private static byte[] SubjectPublicKey(ECParameters p)
    {
        var b = new byte[1 + p.Q.X!.Length + p.Q.Y!.Length];
        b[0] = 4;
        p.Q.X.CopyTo(b, 1);
        p.Q.Y.CopyTo(b, 1 + p.Q.X.Length);
        return b;
    }

    /// <summary>Dev mode (no control plane): a self-signed certificate over the same identity key.</summary>
    public void InstallSelfSigned(string host)
    {
        lock (_gate)
        {
            if (_leaf is not null && _leaf.NotAfter > DateTime.UtcNow.AddDays(30) && _leaf.GetNameInfo(X509NameType.DnsName, false) == host)
            {
                return;
            }
        }

        var req = new CertificateRequest("CN=" + host, _key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(host);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));
        var loaded = Pfx.Load(cert.Export(X509ContentType.Pfx));
        SslCertificateTrust? trust;
        lock (_gate)
        {
            trust = _clientTrust;
        }

        var ctx = SslStreamCertificateContext.Create(loaded, null, offline: true, trust);
        lock (_gate)
        {
            _leaf = loaded;
            _intermediates = new X509Certificate2Collection();
            _ctx = ctx;
            _chainDer = new List<byte[]> { cert.RawData };
        }
    }
}
