using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace Jellyfin.Plugin.StatocystRelay;

/// <summary>Server-certificate validation that also accepts extra (dev/staging) roots from a PEM bundle file.</summary>
public static class TrustValidator
{
    /// <summary>Creates a validation callback: system trust first, then the optional extra roots.</summary>
    public static RemoteCertificateValidationCallback Create(string? extraRootsFile)
    {
        X509Certificate2Collection? roots = null;
        if (!string.IsNullOrWhiteSpace(extraRootsFile) && File.Exists(extraRootsFile))
        {
            roots = new X509Certificate2Collection();
            roots.ImportFromPemFile(extraRootsFile);
        }

        return (_, cert, chain, errors) =>
        {
            if (errors == SslPolicyErrors.None)
            {
                return true;
            }

            if (roots is null || cert is null || (errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0)
            {
                return false;
            }

            using var c2 = new X509Certificate2(cert);
            using var custom = new X509Chain();
            custom.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            custom.ChainPolicy.CustomTrustStore.AddRange(roots);
            custom.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            if (chain is not null)
            {
                foreach (var e in chain.ChainElements)
                {
                    custom.ChainPolicy.ExtraStore.Add(e.Certificate);
                }
            }

            return custom.Build(c2);
        };
    }
}
