using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Jellyfin.Plugin.StatocystRelay.Devices;
using Jellyfin.Plugin.StatocystRelay.Ot;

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

    /// <summary>Message type of the OT-mode request (CPace starts with type 1).</summary>
    public const byte MsgOtRequest = 0x10;

    private const int MaxPake = 256;
    private const int MaxEnroll = 16 * 1024;

    private readonly PairingCodeManager _codes;
    private readonly DeviceCa _ca;
    private readonly DeviceRegistry _devices;
    private readonly byte[] _pluginId;
    private readonly OtPairingVerifier? _ot;
    private readonly Func<OtLink?>? _link;
    private readonly Func<string?>? _tunnelId;

    /// <summary>Initializes a new instance of the <see cref="PairingSession"/> class.</summary>
    /// <param name="codes">Code manager.</param>
    /// <param name="ca">Device CA.</param>
    /// <param name="devices">Device registry.</param>
    /// <param name="pluginIdentityHash">SHA-256 of the plugin identity SPKI.</param>
    /// <param name="ot">OT assertion verifier (null: OT mode is not offered and answered with a protocol error).</param>
    /// <param name="link">Gives the linked OT account at the time of the attempt.</param>
    /// <param name="tunnelId">Gives this plugin's own tunnel id.</param>
    public PairingSession(PairingCodeManager codes, DeviceCa ca, DeviceRegistry devices, byte[] pluginIdentityHash, OtPairingVerifier? ot = null, Func<OtLink?>? link = null, Func<string?>? tunnelId = null)
    {
        _ot = ot;
        _link = link;
        _tunnelId = tunnelId;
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
        // The first frame may be an OT-mode request (up to MaxEnroll); a CPace message 1 is still exactly 65 bytes.
        var m1 = await ReadFrameAsync(app, MaxEnroll, ct).ConfigureAwait(false);
        if (m1 is { Length: > 0 } && m1[0] == MsgOtRequest && _ot is not null)
        {
            return await RunOtAsync(app, m1, exporter, ct).ConfigureAwait(false);
        }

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
        if (m5 is null || m5.Length < 2 || m5[0] != 5)
        {
            await TrySendAsync(app, ErrorFrame("bad_request", "expected message 5"), ct).ConfigureAwait(false);
            return PairingOutcome.EnrollmentFailed;
        }

        return await EnrollAsync(app, m5.AsMemory(1), deviceKeyHash, ct).ConfigureAwait(false);
    }

    /// <summary>OT mode: one request carrying the assertion and the enrolment data; answered with message 6 or 7 like CPace's last step.</summary>
    private async Task<PairingOutcome> RunOtAsync(Stream app, byte[] m1, byte[] exporter, CancellationToken ct)
    {
        if (!_codes.TryBeginAssertionAttempt())
        {
            await TrySendAsync(app, ErrorFrame("ot_rate_limited", "too many pairing attempts, try again later"), ct).ConfigureAwait(false);
            return PairingOutcome.Refused;
        }

        var link = _link?.Invoke();
        var tunnelId = _tunnelId?.Invoke();
        if (link is null || string.IsNullOrEmpty(tunnelId))
        {
            await TrySendAsync(app, ErrorFrame("ot_not_linked", "this server is not linked to a statocyst.app account"), ct).ConfigureAwait(false);
            return PairingOutcome.Refused;
        }

        string? assertion = null;
        try
        {
            using var doc = JsonDocument.Parse(m1.AsMemory(1));
            assertion = doc.RootElement.GetProperty("assertion").GetString();
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
        }

        if (string.IsNullOrEmpty(assertion))
        {
            _codes.AssertionFailed();
            await TrySendAsync(app, ErrorFrame("bad_request", "malformed pairing request"), ct).ConfigureAwait(false);
            return PairingOutcome.ProtocolError;
        }

        try
        {
            await _ot!.VerifyAsync(assertion, link, tunnelId, exporter, ct).ConfigureAwait(false);
        }
        catch (OtJwtException)
        {
            // One generic answer for every reason: the peer learns nothing about which check failed.
            _codes.AssertionFailed();
            await TrySendAsync(app, ErrorFrame("ot_assertion_invalid", "the pairing assertion was not accepted"), ct).ConfigureAwait(false);
            return PairingOutcome.ConfirmationFailed;
        }

        _codes.AssertionSucceeded();
        return await EnrollAsync(app, m1.AsMemory(1), null, ct).ConfigureAwait(false);
    }

    private async Task<PairingOutcome> EnrollAsync(Stream app, ReadOnlyMemory<byte> json, byte[]? deviceKeyHash, CancellationToken ct)
    {
        try
        {
            var (name, csr) = ParseEnrollRequest(json.Span);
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
            await TrySendAsync(app, ErrorFrame(ex.Code, ex.Message), ct).ConfigureAwait(false);
            return PairingOutcome.EnrollmentFailed;
        }
    }

    private static byte[] ErrorFrame(string code, string message) =>
        Cpace.Cat(new byte[] { 7 }, JsonSerializer.SerializeToUtf8Bytes(new { code, message }));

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
