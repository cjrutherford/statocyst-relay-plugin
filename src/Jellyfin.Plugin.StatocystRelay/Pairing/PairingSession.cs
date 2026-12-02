using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Jellyfin.Plugin.StatocystRelay.Devices;

namespace Jellyfin.Plugin.StatocystRelay.Pairing;

/// <summary>How a pairing session ended.</summary>
public enum PairingOutcome
{
    /// <summary>A device certificate was issued.</summary>
    Paired,

    /// <summary>The code was locked, consumed, expired or lost a race.</summary>
    Refused,

    /// <summary>Key confirmation failed (wrong secret or channel).</summary>
    ConfirmationFailed,

    /// <summary>Malformed message.</summary>
    ProtocolError,

    /// <summary>The peer closed the connection mid-exchange (an honest app does this when the responder's tag does not verify).</summary>
    Aborted,

    /// <summary>PAKE succeeded but the CSR was refused.</summary>
    EnrollmentFailed,
}

/// <summary>
/// Plugin side of the pairing protocol (see PROTOCOL.md) over an already-established, channel-bound TLS stream:
/// CPace with key confirmation, then CSR enrolment. Messages are u32 big-endian length-prefixed.
/// </summary>
public sealed class PairingSession
{
    /// <summary>Status byte: success.</summary>
    public const byte StatusOk = 0;

    /// <summary>Status byte: key confirmation failed.</summary>
    public const byte StatusConfirmationFailed = 1;

    /// <summary>Status byte: code refused (locked, consumed, expired).</summary>
    public const byte StatusRefused = 2;

    /// <summary>Status byte: malformed message.</summary>
    public const byte StatusProtocolError = 3;

    private const int MaxPake = 256;
    private const int MaxEnroll = 16 * 1024;

    private readonly PairingCodeManager _codes;
    private readonly DeviceCa _ca;
    private readonly DeviceRegistry _devices;
    private readonly byte[] _pluginId;

    /// <summary>Initializes a new instance of the <see cref="PairingSession"/> class.</summary>
    /// <param name="codes">Code manager.</param>
    /// <param name="ca">Device CA.</param>
    /// <param name="devices">Device registry.</param>
    /// <param name="pluginIdentityHash">SHA-256 of the plugin identity SPKI.</param>
    public PairingSession(PairingCodeManager codes, DeviceCa ca, DeviceRegistry devices, byte[] pluginIdentityHash)
    {
        _codes = codes;
        _ca = ca;
        _devices = devices;
        _pluginId = pluginIdentityHash;
    }

    /// <summary>Runs one session.</summary>
    /// <param name="app">Application-data stream of the pairing TLS connection.</param>
    /// <param name="exporter">RFC 9266 tls-exporter value of that connection (32 bytes).</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public async Task<PairingOutcome> RunAsync(Stream app, byte[] exporter, CancellationToken ct)
    {
        var m1 = await ReadFrameAsync(app, MaxPake, ct).ConfigureAwait(false);
        if (m1 is null || m1.Length != 65 || m1[0] != 1)
        {
            await TrySendAsync(app, new byte[] { 4, StatusProtocolError }, ct).ConfigureAwait(false);
            return PairingOutcome.ProtocolError;
        }

        // The attempt is spent here, before any cryptography, so abandoned or parallel sessions each cost one.
        var code = _codes.BeginAttempt();
        if (code is null)
        {
            await TrySendAsync(app, new byte[] { 4, StatusRefused }, ct).ConfigureAwait(false);
            return PairingOutcome.Refused;
        }

        var responder = new CpaceResponder(code.Secret, exporter, Cpace.SidFor(code.Lookup), _pluginId);
        byte[] m2;
        try
        {
            m2 = responder.OnMsg1(m1);
        }
        catch (CryptographicException)
        {
            await TrySendAsync(app, new byte[] { 4, StatusProtocolError }, ct).ConfigureAwait(false);
            return PairingOutcome.ProtocolError;
        }

        await WriteFrameAsync(app, m2, ct).ConfigureAwait(false);
        var m3 = await ReadFrameAsync(app, MaxPake, ct).ConfigureAwait(false);
        byte[] deviceKeyHash;
        try
        {
            if (m3 is null)
            {
                return PairingOutcome.Aborted;
            }

            deviceKeyHash = responder.OnMsg3(m3);
        }
        catch (Exception ex) when (ex is CryptographicException or InvalidDataException)
        {
            await TrySendAsync(app, new byte[] { 4, StatusConfirmationFailed }, ct).ConfigureAwait(false);
            return PairingOutcome.ConfirmationFailed;
        }

        if (!_codes.Consume(code))
        {
            await TrySendAsync(app, new byte[] { 4, StatusRefused }, ct).ConfigureAwait(false);
            return PairingOutcome.Refused;
        }

        await WriteFrameAsync(app, new byte[] { 4, StatusOk }, ct).ConfigureAwait(false);

        // From here on the device is authenticated: CSR exchange.
        var m5 = await ReadFrameAsync(app, MaxEnroll, ct).ConfigureAwait(false);
        try
        {
            if (m5 is null || m5.Length < 2 || m5[0] != 5)
            {
                throw new EnrollmentException("bad_request", "expected message 5");
            }

            var (name, csr) = ParseEnrollRequest(m5.AsSpan(1));
            var (cert, dev) = DeviceEnrollment.Enroll(_ca, _devices, csr, deviceKeyHash, name);
            var body = JsonSerializer.SerializeToUtf8Bytes(new
            {
                deviceId = dev.Id,
                deviceCert = Convert.ToBase64String(cert.CertDer),
                deviceCaCert = Convert.ToBase64String(_ca.CaCertDer),
                pluginSpkiSha256 = Cpace.Hex(_pluginId),
                notAfter = cert.NotAfter.ToString("O"),
            });
            await WriteFrameAsync(app, Cpace.Cat(new byte[] { 6 }, body), ct).ConfigureAwait(false);
            return PairingOutcome.Paired;
        }
        catch (EnrollmentException ex)
        {
            var body = JsonSerializer.SerializeToUtf8Bytes(new { code = ex.Code, message = ex.Message });
            await TrySendAsync(app, Cpace.Cat(new byte[] { 7 }, body), ct).ConfigureAwait(false);
            return PairingOutcome.EnrollmentFailed;
        }
    }

    private static (string Name, byte[] Csr) ParseEnrollRequest(ReadOnlySpan<byte> json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json.ToArray());
            var root = doc.RootElement;
            var name = root.GetProperty("name").GetString() ?? string.Empty;
            var csr = Convert.FromBase64String(root.GetProperty("csr").GetString() ?? string.Empty);
            name = new string(name.Where(c => !char.IsControl(c)).ToArray()).Trim();
            if (name.Length == 0 || name.Length > 64)
            {
                throw new EnrollmentException("bad_request", "name must be 1 to 64 characters");
            }

            return (name, csr);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or FormatException or InvalidOperationException)
        {
            throw new EnrollmentException("bad_request", "malformed enrolment request");
        }
    }

    private static async Task<byte[]?> ReadFrameAsync(Stream s, int max, CancellationToken ct)
    {
        var h = new byte[4];
        try
        {
            await s.ReadExactlyAsync(h, ct).ConfigureAwait(false);
            int n = (h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3];
            if (n <= 0 || n > max)
            {
                return null;
            }

            var b = new byte[n];
            await s.ReadExactlyAsync(b, ct).ConfigureAwait(false);
            return b;
        }
        catch (EndOfStreamException)
        {
            return null;
        }
    }

    private static async Task WriteFrameAsync(Stream s, byte[] m, CancellationToken ct)
    {
        var h = new[] { (byte)(m.Length >> 24), (byte)(m.Length >> 16), (byte)(m.Length >> 8), (byte)m.Length };
        await s.WriteAsync(Cpace.Cat(h, m), ct).ConfigureAwait(false);
        await s.FlushAsync(ct).ConfigureAwait(false);
    }

    private static async Task TrySendAsync(Stream s, byte[] m, CancellationToken ct)
    {
        try
        {
            await WriteFrameAsync(s, m, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
        }
    }
}
