using System.Security.Cryptography.X509Certificates;

namespace Jellyfin.Plugin.StatocystRelay;

internal static class Pfx
{
    /// <summary>Loads a PKCS#12 blob on both .NET 8 and newer runtimes.</summary>
    public static X509Certificate2 Load(byte[] pfx)
    {
#if NET9_0_OR_GREATER
        return X509CertificateLoader.LoadPkcs12(pfx, null);
#else
        return new X509Certificate2(pfx);
#endif
    }
}
