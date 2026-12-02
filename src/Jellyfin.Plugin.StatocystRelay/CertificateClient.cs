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

/// <summary>Talks to the control plane's certificate endpoint.</summary>
public static class CertificateClient
{
    /// <summary>POST /v1/connectors/{id}/certificate with the CSR; returns the PEM chain.</summary>
    public static async Task<string> RequestAsync(string controlUrl, string id, string token, string csrPem, string? extraRootsFile, CancellationToken ct)
    {
        using var handler = new SocketsHttpHandler
        {
            SslOptions = { RemoteCertificateValidationCallback = TrustValidator.Create(extraRootsFile) },
            ConnectTimeout = TimeSpan.FromSeconds(10),
        };
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromMinutes(3) };
        using var req = new HttpRequestMessage(HttpMethod.Post, $"{controlUrl.TrimEnd('/')}/v1/connectors/{id}/certificate");
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        req.Content = new StringContent(JsonSerializer.Serialize(new { csr = csrPem }), Encoding.UTF8, "application/json");
        using var res = await http.SendAsync(req, ct).ConfigureAwait(false);
        var body = await res.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!res.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"control plane returned {(int)res.StatusCode}: {body}");
        }

        using var doc = JsonDocument.Parse(body);
        return doc.RootElement.GetProperty("chain").GetString() ?? throw new InvalidOperationException("no chain in response");
    }
}
