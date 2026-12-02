using System.IO.Pipelines;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Jellyfin.Plugin.StatocystRelay.Tunnel;
using Xunit;
using Xunit.Abstractions;

namespace Jellyfin.Plugin.StatocystRelay.Tests;

public class FlowAndTrustTests
{
    private readonly ITestOutputHelper _out;

    public FlowAndTrustTests(ITestOutputHelper o) => _out = o;

    /// <summary>One direction of a simulated link: unlimited bandwidth, fixed one-way latency.</summary>
    private sealed class DelayPipe
    {
        private readonly Pipe _pipe = new(new PipeOptions(pauseWriterThreshold: 64 << 20, resumeWriterThreshold: 32 << 20));
        private readonly System.Threading.Channels.Channel<(long At, byte[] Data)> _q = System.Threading.Channels.Channel.CreateUnbounded<(long, byte[])>();

        public DelayPipe(TimeSpan delay)
        {
            _ = Task.Run(async () =>
            {
                await foreach (var (at, data) in _q.Reader.ReadAllAsync())
                {
                    var wait = at - Environment.TickCount64;
                    if (wait > 0)
                    {
                        await Task.Delay((int)wait);
                    }

                    await _pipe.Writer.WriteAsync(data);
                }
            });
            Delay = (int)delay.TotalMilliseconds;
        }

        public int Delay { get; }

        public Stream Reader => _pipe.Reader.AsStream();

        public void Write(ReadOnlyMemory<byte> b) => _q.Writer.TryWrite((Environment.TickCount64 + Delay, b.ToArray()));
    }

    private sealed class Duplex : Stream
    {
        private readonly Stream _r;
        private readonly DelayPipe _w;

        public Duplex(Stream r, DelayPipe w) { _r = r; _w = w; }

        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override ValueTask<int> ReadAsync(Memory<byte> b, CancellationToken ct = default) => _r.ReadAsync(b, ct);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> b, CancellationToken ct = default) { _w.Write(b); return ValueTask.CompletedTask; }
        public override int Read(byte[] b, int o, int c) => _r.Read(b, o, c);
        public override void Write(byte[] b, int o, int c) => _w.Write(b.AsMemory(o, c));
        public override void Flush() { }
        public override Task FlushAsync(CancellationToken ct) => Task.CompletedTask;
        public override long Seek(long o, SeekOrigin s) => throw new NotSupportedException();
        public override void SetLength(long v) => throw new NotSupportedException();
    }

    private async Task<(double Mbit, int Window)> RunAsync(MuxOptions opt, int size, int oneWayMs)
    {
        var ab = new DelayPipe(TimeSpan.FromMilliseconds(oneWayMs));
        var ba = new DelayPipe(TimeSpan.FromMilliseconds(oneWayMs));
        var accepted = new TaskCompletionSource<TunnelStream>();
        var a = new TunnelMux(new Duplex(ba.Reader, ab), options: opt);
        var b = new TunnelMux(new Duplex(ab.Reader, ba), options: opt) { OnStream = s => { accepted.SetResult(s); return Task.CompletedTask; } };
        _ = a.RunAsync(default);
        _ = b.RunAsync(default);
        var s = await a.OpenAsync("203.0.113.7:1", 1);
        var peer = await accepted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await Task.Delay(4 * oneWayMs); // first RTT probe
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var writer = Task.Run(async () =>
        {
            var buf = new byte[64 << 10];
            for (int sent = 0; sent < size; sent += buf.Length)
            {
                await s.WriteAsync(buf);
            }

            await s.CloseWriteAsync();
        });
        long n = 0;
        var rb = new byte[64 << 10];
        int r;
        while ((r = await peer.ReadAsync(rb)) > 0)
        {
            n += r;
        }

        await writer;
        sw.Stop();
        int win = peer.Window;
        a.Close();
        b.Close();
        return (n * 8 / 1e6 / sw.Elapsed.TotalSeconds, win);
    }

    [Fact]
    public async Task AdaptiveWindowClears50MbitAt100msRtt()
    {
        const int size = 16 << 20;
        var fixedRes = await RunAsync(new MuxOptions { MaxWindow = 1 }, size, 50);
        var adaptive = await RunAsync(new MuxOptions(), size, 50);
        _out.WriteLine($"RTT 100ms, 16 MiB single stream: fixed 256 KiB {fixedRes.Mbit:F1} Mbit/s (window {fixedRes.Window}); adaptive {adaptive.Mbit:F1} Mbit/s (window {adaptive.Window})");
        Assert.True(fixedRes.Mbit < 30, $"fixed window unexpectedly fast: {fixedRes.Mbit}");
        Assert.True(adaptive.Mbit >= 50, $"adaptive {adaptive.Mbit} Mbit/s");
        Assert.True(adaptive.Window <= 4 << 20);
    }

    [Fact]
    public void TunnelBudgetCapsWindows()
    {
        var b = new WindowBudget(1000);
        Assert.Equal(600, b.ReserveUpTo(600));
        Assert.Equal(400, b.ReserveUpTo(900));
        Assert.Equal(0, b.ReserveUpTo(1));
        b.Release(1000);
        Assert.Equal(0, b.Used);
    }

    [Fact]
    public void IdentityKeySurvivesRenewalAndRestart()
    {
        var dir = Path.Combine(Path.GetTempPath(), "relay-" + Guid.NewGuid());
        try
        {
            var store = CertStore.Open(dir);
            var spki = store.SpkiSha256();
            string Issue(CertStore s, TimeSpan life)
            {
                // a stand-in CA that signs the CSR
                using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                var ca = new CertificateRequest("CN=test ca", caKey, HashAlgorithmName.SHA256);
                ca.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                using var caCert = ca.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10));
                var csr = CertificateRequest.LoadSigningRequestPem(s.CreateCsrPem("abcde12345.tunnel.localtest"), HashAlgorithmName.SHA256, CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
                var san = new SubjectAlternativeNameBuilder();
                san.AddDnsName("abcde12345.tunnel.localtest");
                var req = new CertificateRequest(csr.SubjectName, csr.PublicKey, HashAlgorithmName.SHA256);
                req.CertificateExtensions.Add(san.Build());
                using var leaf = req.Create(caCert, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow + life, RandomNumberGenerator.GetBytes(8));
                return leaf.ExportCertificatePem() + "\n" + caCert.ExportCertificatePem() + "\n";
            }

            store.Install(Issue(store, TimeSpan.FromHours(3)));
            Assert.NotNull(store.Context);
            var renew = store.RenewAt!.Value - store.NotBefore!.Value;
            Assert.InRange(renew.TotalMinutes, 119, 121); // 2/3 of 3 h
            var first = store.NotAfter;

            store.Install(Issue(store, TimeSpan.FromHours(6))); // renewal: new cert, same key
            Assert.NotEqual(first, store.NotAfter);
            Assert.Equal(spki, store.SpkiSha256());

            var reopened = CertStore.Open(dir); // restart: key and chain come back from disk
            Assert.Equal(spki, reopened.SpkiSha256());
            Assert.NotNull(reopened.Context);
            if (!OperatingSystem.IsWindows())
            {
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(dir, "identity.key")));
            }

            // a certificate for somebody else's key is refused
            var other = CertStore.Open(Path.Combine(dir, "other"));
            Assert.Throws<CryptographicException>(() => store.Install(Issue(other, TimeSpan.FromHours(1))));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nX-Statocyst-SelfTest: remote=192.0.2.55;local=false\r\n\r\n", RelaySelfTest.Outcome.Pass)]
    [InlineData("HTTP/1.1 200 OK\r\nX-Statocyst-SelfTest: remote=127.0.0.1;local=true\r\n\r\n", RelaySelfTest.Outcome.Misclassified)]
    [InlineData("HTTP/1.1 200 OK\r\nX-Statocyst-SelfTest: remote=192.0.2.55;local=true\r\n\r\n", RelaySelfTest.Outcome.Misclassified)]
    [InlineData("HTTP/1.1 503 Service Unavailable\r\n\r\n", RelaySelfTest.Outcome.PassRemoteBlocked)]
    [InlineData("HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/html\r\n\r\n<!DOCTYPE html><html>starting</html>", RelaySelfTest.Outcome.Unreachable)]
    [InlineData("HTTP/1.1 502 Error\r\n\r\n", RelaySelfTest.Outcome.Unreachable)]
    [InlineData("HTTP/1.1 404 Not Found\r\n\r\n", RelaySelfTest.Outcome.Unexpected)]
    public void SelfTestEvaluation(string raw, RelaySelfTest.Outcome expected) =>
        Assert.Equal(expected, RelaySelfTest.Evaluate(raw).Item1);
}
