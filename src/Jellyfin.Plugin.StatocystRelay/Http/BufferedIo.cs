namespace Jellyfin.Plugin.StatocystRelay.Http;

/// <summary>A read buffer over a stream that supports head/line reads and bounded copies.</summary>
internal sealed class BufferedIo
{
    private readonly Stream _s;
    private byte[] _buf = new byte[32 * 1024];
    private int _start;
    private int _end;

    public BufferedIo(Stream s) => _s = s;

    public Stream Inner => _s;

    private async ValueTask<bool> FillAsync(CancellationToken ct)
    {
        if (_start == _end)
        {
            _start = _end = 0;
        }
        else if (_end == _buf.Length)
        {
            if (_start > 0)
            {
                Buffer.BlockCopy(_buf, _start, _buf, 0, _end - _start);
                _end -= _start;
                _start = 0;
            }
            else
            {
                Array.Resize(ref _buf, _buf.Length * 2);
            }
        }

        int n = await _s.ReadAsync(_buf.AsMemory(_end), ct).ConfigureAwait(false);
        if (n == 0)
        {
            return false;
        }

        _end += n;
        return true;
    }

    /// <summary>Reads through CRLFCRLF, at most <paramref name="max"/> bytes. Null on EOF before any byte.</summary>
    public async Task<byte[]?> ReadHeadAsync(int max, CancellationToken ct)
    {
        int scanned = 0;
        while (true)
        {
            var span = _buf.AsSpan(_start, _end - _start);
            int from = Math.Max(0, scanned - 3);
            int i = span[from..].IndexOf("\r\n\r\n"u8);
            if (i >= 0)
            {
                int len = from + i + 4;
                if (len > max)
                {
                    throw new RelayHttpException(431, "head too large");
                }

                var head = span[..len].ToArray();
                _start += len;
                return head;
            }

            scanned = span.Length;
            if (scanned > max)
            {
                throw new RelayHttpException(431, "head too large");
            }

            if (!await FillAsync(ct).ConfigureAwait(false))
            {
                if (scanned == 0)
                {
                    return null;
                }

                throw new RelayHttpException(400, "connection closed mid-head");
            }
        }
    }

    /// <summary>Reads a CRLF-terminated line (returned with the CRLF).</summary>
    public async Task<byte[]> ReadLineAsync(int max, CancellationToken ct)
    {
        int scanned = 0;
        while (true)
        {
            var span = _buf.AsSpan(_start, _end - _start);
            int i = span[scanned..].IndexOf((byte)'\n');
            if (i >= 0)
            {
                int len = scanned + i + 1;
                var line = span[..len].ToArray();
                _start += len;
                return line;
            }

            scanned = span.Length;
            if (scanned > max)
            {
                throw new RelayHttpException(400, "line too long");
            }

            if (!await FillAsync(ct).ConfigureAwait(false))
            {
                throw new EndOfStreamException();
            }
        }
    }

    public async ValueTask<int> ReadAsync(Memory<byte> dest, CancellationToken ct)
    {
        if (_start == _end && !await FillAsync(ct).ConfigureAwait(false))
        {
            return 0;
        }

        int n = Math.Min(dest.Length, _end - _start);
        _buf.AsMemory(_start, n).CopyTo(dest);
        _start += n;
        return n;
    }

    /// <summary>Copies exactly n bytes to dest (EndOfStreamException if short).</summary>
    public async Task CopyExactAsync(Stream dest, long n, CancellationToken ct)
    {
        var tmp = new byte[64 * 1024];
        while (n > 0)
        {
            int got = await ReadAsync(tmp.AsMemory(0, (int)Math.Min(tmp.Length, n)), ct).ConfigureAwait(false);
            if (got == 0)
            {
                throw new EndOfStreamException();
            }

            await dest.WriteAsync(tmp.AsMemory(0, got), ct).ConfigureAwait(false);
            n -= got;
        }
    }

    /// <summary>Copies until EOF.</summary>
    public async Task CopyAllAsync(Stream dest, CancellationToken ct)
    {
        var tmp = new byte[64 * 1024];
        int got;
        while ((got = await ReadAsync(tmp, ct).ConfigureAwait(false)) > 0)
        {
            await dest.WriteAsync(tmp.AsMemory(0, got), ct).ConfigureAwait(false);
        }
    }

    /// <summary>Relays a chunked body verbatim, including trailers.</summary>
    public async Task CopyChunkedAsync(Stream dest, CancellationToken ct)
    {
        while (true)
        {
            var line = await ReadLineAsync(4096, ct).ConfigureAwait(false);
            var text = System.Text.Encoding.ASCII.GetString(line).TrimEnd('\r', '\n');
            int semi = text.IndexOf(';');
            var hex = (semi < 0 ? text : text[..semi]).Trim();
            if (!long.TryParse(hex, System.Globalization.NumberStyles.AllowHexSpecifier, null, out var size) || size < 0)
            {
                throw new RelayHttpException(400, "bad chunk size");
            }

            await dest.WriteAsync(line, ct).ConfigureAwait(false);
            if (size == 0)
            {
                while (true)
                {
                    var t = await ReadLineAsync(8192, ct).ConfigureAwait(false);
                    await dest.WriteAsync(t, ct).ConfigureAwait(false);
                    if (t.Length <= 2)
                    {
                        return;
                    }
                }
            }

            await CopyExactAsync(dest, size, ct).ConfigureAwait(false);
            var crlf = await ReadLineAsync(2, ct).ConfigureAwait(false);
            if (crlf.Length != 2 || crlf[0] != '\r')
            {
                throw new RelayHttpException(400, "bad chunk terminator");
            }

            await dest.WriteAsync(crlf, ct).ConfigureAwait(false);
        }
    }
}
