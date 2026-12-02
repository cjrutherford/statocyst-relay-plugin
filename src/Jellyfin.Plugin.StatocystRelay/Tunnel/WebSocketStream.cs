using System.Net.WebSockets;

namespace Jellyfin.Plugin.StatocystRelay.Tunnel;

/// <summary>Presents a binary <see cref="WebSocket"/> as a byte <see cref="Stream"/> (frames are self-delimiting).</summary>
public sealed class WebSocketStream : Stream
{
    private readonly WebSocket _ws;

    public WebSocketStream(WebSocket ws) => _ws = ws;

    public override bool CanRead => true;

    public override bool CanWrite => true;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
    {
        if (_ws.State is WebSocketState.Closed or WebSocketState.CloseReceived or WebSocketState.Aborted)
        {
            return 0;
        }

        var r = await _ws.ReceiveAsync(buffer, ct).ConfigureAwait(false);
        return r.MessageType == WebSocketMessageType.Close ? 0 : r.Count;
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) =>
        _ws.SendAsync(buffer, WebSocketMessageType.Binary, true, ct);

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override void Flush()
    {
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _ws.Abort();
            _ws.Dispose();
        }

        base.Dispose(disposing);
    }
}
