using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Jellyfin.Plugin.StatocystRelay.Devices;

/// <summary>A CSR was refused; <see cref="Code"/> is the wire error code.</summary>
public sealed class EnrollmentException : Exception
{
    /// <summary>Initializes a new instance of the <see cref="EnrollmentException"/> class.</summary>
    /// <param name="code">Wire error code.</param>
    /// <param name="message">Message.</param>
    public EnrollmentException(string code, string message)
        : base(message) => Code = code;

    /// <summary>Gets the wire error code.</summary>
    public string Code { get; }
}

/// <summary>Turns a PAKE-authenticated device identity plus a CSR into a device certificate and a registry entry.</summary>
public static class DeviceEnrollment
{
    /// <summary>Validates the CSR, binds it to the CPace device identity, signs it and records the device.</summary>
    /// <param name="ca">Device CA.</param>
    /// <param name="devices">Registry.</param>
    /// <param name="csrDer">PKCS#10 request.</param>
    /// <param name="authenticatedKeyHash">The device identity confirmed by CPace (SHA-256 of its SPKI); null in OT mode, where the assertion authenticates the account and the CSR proves possession of its own key.</param>
    /// <param name="name">Device name.</param>
    /// <returns>The issued certificate and device record.</returns>
    public static (IssuedCert Cert, DeviceRecord Device) Enroll(DeviceCa ca, DeviceRegistry devices, byte[] csrDer, byte[]? authenticatedKeyHash, string name)
    {
        CertificateRequest req;
        try
        {
            req = CertificateRequest.LoadSigningRequest(csrDer, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.Default);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new EnrollmentException("csr_invalid", "CSR could not be parsed or its signature is invalid");
        }

        if (!DeviceCa.IsP256(req.PublicKey))
        {
            throw new EnrollmentException("csr_key_unsupported", "device key must be ECDSA P-256");
        }

        var hash = DeviceCa.SpkiHash(req.PublicKey);
        if (authenticatedKeyHash is not null && !CryptographicOperations.FixedTimeEquals(hash, authenticatedKeyHash))
        {
            throw new EnrollmentException("csr_key_mismatch", "CSR key does not match the key authenticated by the pairing exchange");
        }

        var id = Guid.NewGuid().ToString("N");
        var issued = ca.Issue(req.PublicKey, id);
        var rec = new DeviceRecord
        {
            Id = id,
            Name = name,
            SpkiSha256 = Convert.ToHexString(hash).ToLowerInvariant(),
            PairedAt = DateTimeOffset.UtcNow,
            CertSerial = issued.SerialHex,
            CertNotAfter = issued.NotAfter,
        };
        devices.Add(rec);
        return (issued, rec);
    }
}
