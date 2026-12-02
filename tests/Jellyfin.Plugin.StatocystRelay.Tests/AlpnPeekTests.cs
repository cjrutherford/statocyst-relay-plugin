using System.Net.Security;
using Jellyfin.Plugin.StatocystRelay.Pairing;
using Xunit;

namespace Jellyfin.Plugin.StatocystRelay.Tests;

public class AlpnPeekTests
{
    /// <summary>Captures what a real SslStream client sends first.</summary>
    private sealed class Capture : Stream
    {
        public readonly MemoryStream Written = new();

        public override bool CanRead => true;

        public override bool CanWrite => true;

        public override bool CanSeek => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new IOException("stop");

        public override void Write(byte[] buffer, int offset, int count) => Written.Write(buffer, offset, count);

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }

    private static async Task<byte[]> RealHello(string host, params string[] alpn)
    {
        var cap = new Capture();
        await using var ssl = new SslStream(cap);
        var opts = new SslClientAuthenticationOptions { TargetHost = host };
        if (alpn.Length > 0)
        {
            opts.ApplicationProtocols = alpn.Select(a => new SslApplicationProtocol(a)).ToList();
        }

        await Assert.ThrowsAnyAsync<Exception>(() => ssl.AuthenticateAsClientAsync(opts));
        return cap.Written.ToArray();
    }

    [Fact]
    public async Task ParsesPairAlpnAndSni()
    {
        var r = AlpnPeek.Parse(await RealHello("abcde12345.tunnel.localtest", "statocyst-pair/1"));
        Assert.Equal(AlpnPeek.Status.Ok, r.Status);
        Assert.Equal(new[] { "statocyst-pair/1" }, r.Alpn);
        Assert.Equal("abcde12345.tunnel.localtest", r.Sni);
    }

    [Fact]
    public async Task ParsesMultipleAndHttp11()
    {
        var r = AlpnPeek.Parse(await RealHello("h.example", "h2", "http/1.1"));
        Assert.Equal(new[] { "h2", "http/1.1" }, r.Alpn);
    }

    [Fact]
    public async Task NoAlpnIsEmpty()
    {
        var r = AlpnPeek.Parse(await RealHello("h.example"));
        Assert.Equal(AlpnPeek.Status.Ok, r.Status);
        Assert.Empty(r.Alpn);
    }

    [Fact]
    public async Task EveryTruncationNeedsMoreAndNeverThrows()
    {
        var hello = await RealHello("h.example", "statocyst-pair/1");
        for (int i = 0; i < hello.Length; i++)
        {
            Assert.Equal(AlpnPeek.Status.NeedMore, AlpnPeek.Parse(hello.AsSpan(0, i)).Status);
        }

        Assert.Equal(AlpnPeek.Status.Ok, AlpnPeek.Parse(hello).Status);
    }

    [Fact]
    public async Task HelloSplitAcrossRecordsIsReassembled()
    {
        var hello = await RealHello("h.example", "statocyst-pair/1");
        int len = (hello[3] << 8) | hello[4];
        var body = hello[5..(5 + len)];
        int cut = 40;
        byte[] Rec(byte[] b) => new byte[] { 22, 3, 1, (byte)(b.Length >> 8), (byte)b.Length }.Concat(b).ToArray();
        var split = Rec(body[..cut]).Concat(Rec(body[cut..])).ToArray();
        var r = AlpnPeek.Parse(split);
        Assert.Equal(AlpnPeek.Status.Ok, r.Status);
        Assert.Equal(new[] { "statocyst-pair/1" }, r.Alpn);
    }

    [Fact]
    public void RejectsNonTls()
    {
        Assert.Equal(AlpnPeek.Status.Invalid, AlpnPeek.Parse("GET / HTTP/1.1\r\n\r\n"u8).Status);
        Assert.Equal(AlpnPeek.Status.Invalid, AlpnPeek.Parse(new byte[] { 22, 3, 1, 0, 4, 2, 0, 0, 0 }).Status); // not a ClientHello
    }

    [Fact]
    public async Task PeekReplaysAllBytes()
    {
        var hello = await RealHello("h.example", "statocyst-pair/1");
        var tail = new byte[] { 1, 2, 3, 4 };
        using var src = new MemoryStream(hello.Concat(tail).ToArray());
        var (res, consumed) = await AlpnPeek.PeekAsync(src, CancellationToken.None);
        Assert.Equal(AlpnPeek.Status.Ok, res.Status);
        var replay = new PrefixedStream(src, consumed);
        var all = new MemoryStream();
        await replay.CopyToAsync(all);
        Assert.Equal(hello.Concat(tail).ToArray(), all.ToArray());
    }
}
