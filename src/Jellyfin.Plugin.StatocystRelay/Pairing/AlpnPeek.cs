using System.Text;

namespace Jellyfin.Plugin.StatocystRelay.Pairing;

/// <summary>Reads a TLS ClientHello just far enough to see ALPN and SNI, without consuming it from the stream.</summary>
public static class AlpnPeek
{
    /// <summary>ALPN protocol id of the pairing endpoint.</summary>
    public const string PairProtocol = "statocyst-pair/1";

    /// <summary>Largest amount of handshake data buffered before giving up.</summary>
    public const int MaxBytes = 32 * 1024;

    /// <summary>Parser verdict.</summary>
    public enum Status
    {
        NeedMore,
        Ok,
        Invalid,
    }

    /// <summary>Parsed ClientHello summary.</summary>
    /// <param name="Status">Verdict.</param>
    /// <param name="Alpn">Offered ALPN protocol ids (empty if none).</param>
    /// <param name="Sni">Server name, if any.</param>
    public readonly record struct Result(Status Status, IReadOnlyList<string> Alpn, string? Sni);

    /// <summary>Parses the beginning of a TLS connection (records may split the ClientHello).</summary>
    /// <param name="data">Bytes received so far.</param>
    /// <returns>The result.</returns>
    public static Result Parse(ReadOnlySpan<byte> data)
    {
        var hs = new List<byte>();
        int pos = 0;
        while (true)
        {
            if (hs.Count >= 4)
            {
                if (hs[0] != 1)
                {
                    return Fail();
                }

                int len = (hs[1] << 16) | (hs[2] << 8) | hs[3];
                if (len > MaxBytes)
                {
                    return Fail();
                }

                if (hs.Count >= 4 + len)
                {
                    return ParseHello(hs.GetRange(4, len).ToArray());
                }
            }

            if (data.Length - pos < 5)
            {
                return new Result(Status.NeedMore, Array.Empty<string>(), null);
            }

            if (data[pos] != 22 || data[pos + 1] != 3)
            {
                return Fail();
            }

            int rl = (data[pos + 3] << 8) | data[pos + 4];
            if (rl == 0 || rl > 16384)
            {
                return Fail();
            }

            if (data.Length - pos - 5 < rl)
            {
                return new Result(Status.NeedMore, Array.Empty<string>(), null);
            }

            hs.AddRange(data.Slice(pos + 5, rl).ToArray());
            pos += 5 + rl;
        }
    }

    /// <summary>Reads from <paramref name="s"/> until the ClientHello is parseable.</summary>
    /// <param name="s">Stream.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>The parse result and every byte consumed (to be replayed).</returns>
    public static async Task<(Result Result, byte[] Consumed)> PeekAsync(Stream s, CancellationToken ct)
    {
        var buf = new byte[MaxBytes + 1024];
        int n = 0;
        while (true)
        {
            int r = await s.ReadAsync(buf.AsMemory(n), ct).ConfigureAwait(false);
            if (r == 0)
            {
                return (Fail(), buf[..n]);
            }

            n += r;
            var res = Parse(buf.AsSpan(0, n));
            if (res.Status != Status.NeedMore)
            {
                return (res, buf[..n]);
            }

            if (n >= buf.Length)
            {
                return (Fail(), buf[..n]);
            }
        }
    }

    private static Result Fail() => new(Status.Invalid, Array.Empty<string>(), null);

    private static Result ParseHello(byte[] b)
    {
        try
        {
            int p = 2 + 32; // legacy_version, random
            p += 1 + b[p]; // session id
            p += 2 + ((b[p] << 8) | b[p + 1]); // cipher suites
            p += 1 + b[p]; // compression
            if (p == b.Length)
            {
                return new Result(Status.Ok, Array.Empty<string>(), null);
            }

            int extEnd = p + 2 + ((b[p] << 8) | b[p + 1]);
            p += 2;
            if (extEnd > b.Length)
            {
                return Fail();
            }

            var alpn = new List<string>();
            string? sni = null;
            while (p + 4 <= extEnd)
            {
                int type = (b[p] << 8) | b[p + 1];
                int len = (b[p + 2] << 8) | b[p + 3];
                p += 4;
                if (p + len > extEnd)
                {
                    return Fail();
                }

                if (type == 0 && len >= 5)
                {
                    int q = p + 2;
                    if (b[q] == 0)
                    {
                        int nl = (b[q + 1] << 8) | b[q + 2];
                        if (q + 3 + nl <= p + len)
                        {
                            sni = Encoding.ASCII.GetString(b, q + 3, nl);
                        }
                    }
                }
                else if (type == 16 && len >= 2)
                {
                    int q = p + 2;
                    int end = Math.Min(p + len, q + ((b[p] << 8) | b[p + 1]));
                    while (q < end)
                    {
                        int pl = b[q++];
                        if (pl == 0 || q + pl > end)
                        {
                            return Fail();
                        }

                        alpn.Add(Encoding.ASCII.GetString(b, q, pl));
                        q += pl;
                    }
                }

                p += len;
            }

            return new Result(Status.Ok, alpn, sni);
        }
        catch (IndexOutOfRangeException)
        {
            return Fail();
        }
    }
}

/// <summary>Replays already-read bytes before reading from the inner stream.</summary>
public sealed class PrefixedStream : Stream
{
    private readonly Stream _inner;
    private readonly byte[] _prefix;
    private int _pos;

    /// <summary>Initializes a new instance of the <see cref="PrefixedStream"/> class.</summary>
    /// <param name="inner">Underlying stream.</param>
    /// <param name="prefix">Bytes to serve first.</param>
    public PrefixedStream(Stream inner, byte[] prefix)
    {
        _inner = inner;
        _prefix = prefix;
    }

    /// <inheritdoc />
    public override bool CanRead => true;

    /// <inheritdoc />
    public override bool CanWrite => true;

    /// <inheritdoc />
    public override bool CanSeek => false;

    /// <inheritdoc />
    public override long Length => throw new NotSupportedException();

    /// <inheritdoc />
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    /// <inheritdoc />
    public override int Read(byte[] buffer, int offset, int count)
    {
        if (_pos < _prefix.Length)
        {
            int n = Math.Min(count, _prefix.Length - _pos);
            Array.Copy(_prefix, _pos, buffer, offset, n);
            _pos += n;
            return n;
        }

        return _inner.Read(buffer, offset, count);
    }

    /// <inheritdoc />
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (_pos < _prefix.Length)
        {
            int n = Math.Min(buffer.Length, _prefix.Length - _pos);
            _prefix.AsMemory(_pos, n).CopyTo(buffer);
            _pos += n;
            return new ValueTask<int>(n);
        }

        return _inner.ReadAsync(buffer, cancellationToken);
    }

    /// <inheritdoc />
    public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);

    /// <inheritdoc />
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => _inner.WriteAsync(buffer, cancellationToken);

    /// <inheritdoc />
    public override void Flush() => _inner.Flush();

    /// <inheritdoc />
    public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);

    /// <inheritdoc />
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    /// <inheritdoc />
    public override void SetLength(long value) => throw new NotSupportedException();

    /// <inheritdoc />
    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _inner.Dispose();
        }

        base.Dispose(disposing);
    }
}
