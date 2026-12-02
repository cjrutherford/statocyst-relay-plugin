using System.Net;
using System.Text;
using Jellyfin.Plugin.StatocystRelay.Http;

namespace Jellyfin.Plugin.StatocystRelay;

/// <summary>
/// Startup self-test: sends a loopback request through the plugin's own forwarder claiming a TEST-NET client address and
/// checks that Jellyfin classified it as remote. A wrong answer means LAN-only and remote-access-disabled rules would be
/// bypassed for relayed users, so the tunnel must not open.
/// </summary>
public static class RelaySelfTest
{
    /// <summary>RFC 5737 TEST-NET-1 address used as the fake client.</summary>
    public const string TestClientIp = "192.0.2.55";

    /// <summary>Outcome of a self-test run.</summary>
    public enum Outcome
    {
        Pass,
        PassRemoteBlocked,
        Misclassified,
        Unreachable,
        Unexpected,
    }

    /// <summary>Runs the check.</summary>
    /// <param name="forwarder">The same forwarder instance production traffic uses.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>Outcome and human-readable detail.</returns>
    public static async Task<(Outcome Outcome, string Detail)> RunAsync(HttpForwarder forwarder, CancellationToken ct)
    {
        var req = "GET /StatocystRelay/SelfTest HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nX-Forwarded-For: 198.51.100.99\r\n\r\n";
        using var io = new ScriptedStream(Encoding.ASCII.GetBytes(req));
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(15));
            await forwarder.ServeAsync(io, TestClientIp, cts.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            return (Outcome.Unreachable, ex.Message);
        }

        return Evaluate(Encoding.ASCII.GetString(io.Output.ToArray()));
    }

    /// <summary>Interprets the raw HTTP response of the self-test request.</summary>
    /// <param name="raw">Response bytes as text.</param>
    /// <returns>Outcome and detail.</returns>
    public static (Outcome, string) Evaluate(string raw)
    {
        var lines = raw.Split("\r\n");
        var status = lines.Length > 0 ? lines[0] : string.Empty;
        if (status.StartsWith("HTTP/1.1 502", StringComparison.Ordinal) || raw.Length == 0)
        {
            return (Outcome.Unreachable, "Jellyfin not reachable: " + status);
        }

        // Jellyfin answers 503 to remote clients when remote access is disabled: it did classify the client as remote.
        if (status.Contains(" 503", StringComparison.Ordinal))
        {
            // Jellyfin 12.x also answers 503 with an HTML page while it is still starting. Remote-access refusals have no body.
            int split = raw.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            string body = split < 0 ? string.Empty : raw[(split + 4)..].Trim();
            if (body.Length > 0 || raw.Contains("text/html", StringComparison.OrdinalIgnoreCase))
            {
                return (Outcome.Unreachable, "Jellyfin is still starting (503 with a page)");
            }


            return (Outcome.PassRemoteBlocked, "Jellyfin classified the test client as remote and refused it (remote access disabled in Jellyfin)");
        }

        var hdr = lines.FirstOrDefault(l => l.StartsWith("X-Statocyst-SelfTest:", StringComparison.OrdinalIgnoreCase));
        if (!status.Contains(" 200", StringComparison.Ordinal) || hdr is null)
        {
            return (Outcome.Unexpected, "unexpected self-test response: " + status);
        }

        var v = hdr[(hdr.IndexOf(':') + 1)..].Trim();
        bool ipOk = v.Contains($"remote={TestClientIp};", StringComparison.Ordinal);
        bool remote = v.EndsWith("local=false", StringComparison.Ordinal);
        return ipOk && remote
            ? (Outcome.Pass, $"Jellyfin classified {TestClientIp} as remote")
            : (Outcome.Misclassified, $"Jellyfin saw the relayed client as '{v}' (expected remote={TestClientIp};local=false). " +
                "Relayed users would bypass LAN-only/remote-access rules.");
    }

    private sealed class ScriptedStream : Stream
    {
        private readonly MemoryStream _in;

        public ScriptedStream(byte[] input) => _in = new MemoryStream(input);

        public MemoryStream Output { get; } = new();

        public override bool CanRead => true;

        public override bool CanWrite => true;

        public override bool CanSeek => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => _in.Read(buffer, offset, count);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => _in.ReadAsync(buffer, ct);

        public override void Write(byte[] buffer, int offset, int count) => Output.Write(buffer, offset, count);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) => Output.WriteAsync(buffer, ct);

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
