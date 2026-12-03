using System.Globalization;
using System.Text;

namespace Jellyfin.Plugin.StatocystRelay.Sharing;

/// <summary>
/// A write-only stream that accepts what <see cref="ShareHandler"/> writes (a raw HTTP/1.1 response head followed by the body) and
/// replays it onto an ASP.NET response: status and headers first, then the body bytes unchanged. This is how direct mode reuses the
/// relay handler's logic (single-use consume, cookies, ranges, live streaming) without a second implementation.
/// </summary>
internal sealed class RawResponseStream : Stream
{
    private readonly Action<int, List<KeyValuePair<string, string>>> _head;
    private readonly Stream _body;
    private readonly MemoryStream _pending = new();
    private bool _headDone;

    public RawResponseStream(Action<int, List<KeyValuePair<string, string>>> head, Stream body)
    {
        _head = head;
        _body = body;
    }

    public override bool CanRead => false;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default)
    {
        if (_headDone)
        {
            await _body.WriteAsync(buffer, ct).ConfigureAwait(false);
            return;
        }

        _pending.Write(buffer.Span);
        var all = _pending.GetBuffer().AsSpan(0, (int)_pending.Length);
        int end = all.IndexOf("\r\n\r\n"u8);
        if (end < 0)
        {
            if (_pending.Length > 64 * 1024)
            {
                throw new InvalidOperationException("response head too large");
            }

            return;
        }

        var text = Encoding.Latin1.GetString(all[..end]);
        var lines = text.Split("\r\n");
        var status = int.Parse(lines[0].Split(' ')[1], CultureInfo.InvariantCulture);
        var headers = new List<KeyValuePair<string, string>>();
        foreach (var l in lines.Skip(1))
        {
            int c = l.IndexOf(':');
            if (c > 0)
            {
                headers.Add(new(l[..c], l[(c + 1)..].Trim()));
            }
        }

        _head(status, headers);
        _headDone = true;
        var rest = all[(end + 4)..].ToArray();
        _pending.SetLength(0);
        if (rest.Length > 0)
        {
            await _body.WriteAsync(rest, ct).ConfigureAwait(false);
        }
    }

    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override Task FlushAsync(CancellationToken ct) => _headDone ? _body.FlushAsync(ct) : Task.CompletedTask;

    public override void Flush() => FlushAsync(CancellationToken.None).GetAwaiter().GetResult();

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();
}
