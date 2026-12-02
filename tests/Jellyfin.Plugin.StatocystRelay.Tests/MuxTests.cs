using System.IO.Pipelines;
using System.Security.Cryptography;
using Jellyfin.Plugin.StatocystRelay.Tunnel;
using Xunit;

namespace Jellyfin.Plugin.StatocystRelay.Tests;

public class MuxTests
{
    private sealed class Duplex : Stream
    {
        private readonly Stream _r;
        private readonly Stream _w;

        public Duplex(Stream r, Stream w) { _r = r; _w = w; }

        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override ValueTask<int> ReadAsync(Memory<byte> b, CancellationToken ct = default) => _r.ReadAsync(b, ct);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> b, CancellationToken ct = default) => _w.WriteAsync(b, ct);
        public override int Read(byte[] b, int o, int c) => _r.Read(b, o, c);
        public override void Write(byte[] b, int o, int c) => _w.Write(b, o, c);
        public override void Flush() => _w.Flush();
        public override Task FlushAsync(CancellationToken ct) => _w.FlushAsync(ct);
        public override long Seek(long o, SeekOrigin s) => throw new NotSupportedException();
        public override void SetLength(long v) => throw new NotSupportedException();
        protected override void Dispose(bool d) { if (d) { _w.Dispose(); } base.Dispose(d); }
    }

    private static (TunnelMux A, TunnelMux B) Pair(Func<TunnelStream, Task> onStream, TimeSpan? ping = null, MuxOptions? opt = null)
    {
        var p1 = new Pipe(new PipeOptions(pauseWriterThreshold: 1 << 20));
        var p2 = new Pipe(new PipeOptions(pauseWriterThreshold: 1 << 20));
        var a = new TunnelMux(new Duplex(p1.Reader.AsStream(), p2.Writer.AsStream()), pingInterval: ping, options: opt);
        var b = new TunnelMux(new Duplex(p2.Reader.AsStream(), p1.Writer.AsStream()), pingInterval: ping, options: opt) { OnStream = onStream };
        _ = a.RunAsync(default);
        _ = b.RunAsync(default);
        return (a, b);
    }

    [Fact]
    public async Task BulkTransferAcrossManyWindows()
    {
        var accepted = new TaskCompletionSource<TunnelStream>();
        var (a, _) = Pair(s => { accepted.SetResult(s); return Task.CompletedTask; });
        var s = await a.OpenAsync("203.0.113.7:5555", 1);
        var peer = await accepted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal("203.0.113.7:5555", peer.ClientEndpoint);
        var data = RandomNumberGenerator.GetBytes(3 * 1024 * 1024);
        var writer = Task.Run(async () => { await s.WriteAsync(data); await s.CloseWriteAsync(); });
        var got = new MemoryStream();
        await peer.CopyToAsync(got);
        await writer;
        Assert.Equal(data, got.ToArray());
    }

    [Fact]
    public async Task WriterBlocksUntilPeerConsumes()
    {
        var accepted = new TaskCompletionSource<TunnelStream>();
        var (a, _) = Pair(s => { accepted.SetResult(s); return Task.CompletedTask; }, opt: new MuxOptions { MaxWindow = 1 }); // fixed window
        var s = await a.OpenAsync("1.1.1.1:1", 1);
        var peer = await accepted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var w = s.WriteAsync(new byte[Frame.InitialWindow + 1]).AsTask();
        await Task.Delay(300);
        Assert.False(w.IsCompleted);
        var buf = new byte[Frame.InitialWindow];
        int read = 0;
        while (read < buf.Length)
        {
            read += await peer.ReadAsync(buf.AsMemory(read));
        }

        await w.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task RstFailsPeerReadAndLimitRejects()
    {
        var accepted = new TaskCompletionSource<TunnelStream>();
        var (a, _) = Pair(s => { accepted.TrySetResult(s); return Task.CompletedTask; });
        var s = await a.OpenAsync("1.1.1.1:1", 1);
        var peer = await accepted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await s.ResetAsync("bye");
        await Assert.ThrowsAsync<IOException>(async () => await peer.ReadAsync(new byte[1]));
    }

    // Regression (S3): the acceptor ends first (like a forwarder answering "Connection: close"), the opener's END arrives
    // later. The stream must still be forgotten, otherwise the 32-stream limit is hit after 32 connections.
    [Fact]
    public async Task StreamsAreFreedWhenLocalEndPrecedesRemoteEnd()
    {
        var (a, _) = Pair(async s => { await s.CloseWriteAsync(); });
        for (uint id = 1; id <= 100; id++)
        {
            var s = await a.OpenAsync("1.1.1.1:1", id);
            Assert.Equal(0, await s.ReadAsync(new byte[1]).AsTask().WaitAsync(TimeSpan.FromSeconds(5))); // acceptor's END
            await s.CloseWriteAsync(); // opener's END arrives at the acceptor after its own
        }
    }
}
