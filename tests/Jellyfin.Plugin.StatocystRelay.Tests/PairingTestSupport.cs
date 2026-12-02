using System.IO.Pipelines;
using System.Security.Cryptography;
using Jellyfin.Plugin.StatocystRelay.Pairing;

namespace Jellyfin.Plugin.StatocystRelay.Tests;

/// <summary>Initiator side of CPace (the app implements this; kept in tests because the plugin only needs the responder).</summary>
internal sealed class TestInitiator
{
    private readonly byte[] _prs;
    private readonly byte[] _ci;
    private readonly byte[] _sid;
    private readonly byte[] _adA;
    private readonly byte[] _y;
    private readonly byte[]? _expect;
    private byte[] _ya = Array.Empty<byte>();

    public TestInitiator(string secret, byte[] cb, byte[] sid, byte[] deviceFp, byte[]? expectPlugin = null, byte[]? y = null)
    {
        _prs = Cpace.Ascii(secret);
        _ci = Cpace.CiFor(cb);
        _sid = sid;
        _adA = deviceFp;
        _expect = expectPlugin;
        _y = y ?? RandomNumberGenerator.GetBytes(32);
    }

    public byte[] Msg1()
    {
        _ya = Cpace.Share(_prs, _ci, _sid, _y);
        return Cpace.Cat(new byte[] { 1 }, _ya, _adA);
    }

    /// <summary>What an attacker-initiator does: ignore a bad responder tag and send its own Ta anyway.</summary>
    public byte[] Msg3Unchecked(byte[] m2)
    {
        var yb = m2[1..33];
        var adB = m2[33..65];
        var (_, mk) = Cpace.Derive(_sid, _y, yb, _ya, _adA, yb, adB);
        return Cpace.Cat(new byte[] { 3 }, Cpace.Tag(mk, _ya, _adA));
    }

    public (byte[] Msg3, byte[] Pin) OnMsg2(byte[] m)
    {
        if (m.Length != 97 || m[0] != 2)
        {
            throw new InvalidDataException("bad msg2");
        }

        var yb = m[1..33];
        var adB = m[33..65];
        var tb = m[65..];
        if (_expect != null && !Cpace.Eq(adB, _expect))
        {
            throw new CryptographicException("identity mismatch");
        }

        var (_, mk) = Cpace.Derive(_sid, _y, yb, _ya, _adA, yb, adB);
        if (!Cpace.Eq(Cpace.Tag(mk, yb, adB), tb))
        {
            throw new CryptographicException("responder confirmation failed");
        }

        return (Cpace.Cat(new byte[] { 3 }, Cpace.Tag(mk, _ya, _adA)), adB);
    }
}

/// <summary>Two connected in-memory duplex streams.</summary>
internal sealed class DuplexStream : Stream
{
    private readonly Stream _r;
    private readonly Stream _w;

    private DuplexStream(Stream r, Stream w)
    {
        _r = r;
        _w = w;
    }

    public static (DuplexStream A, DuplexStream B) CreatePair()
    {
        var p1 = new Pipe();
        var p2 = new Pipe();
        return (new DuplexStream(p1.Reader.AsStream(), p2.Writer.AsStream()), new DuplexStream(p2.Reader.AsStream(), p1.Writer.AsStream()));
    }

    public override bool CanRead => true;

    public override bool CanWrite => true;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count) => _r.Read(buffer, offset, count);

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => _r.ReadAsync(buffer, ct);

    public override void Write(byte[] buffer, int offset, int count) => _w.Write(buffer, offset, count);

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) => _w.WriteAsync(buffer, ct);

    public override void Flush() => _w.Flush();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _w.Dispose();
        }

        base.Dispose(disposing);
    }
}

internal static class Frames
{
    public static async Task WriteAsync(Stream s, byte[] m)
    {
        await s.WriteAsync(Cpace.Cat(new[] { (byte)(m.Length >> 24), (byte)(m.Length >> 16), (byte)(m.Length >> 8), (byte)m.Length }, m));
        await s.FlushAsync();
    }

    public static async Task<byte[]> ReadAsync(Stream s)
    {
        var h = new byte[4];
        await s.ReadExactlyAsync(h);
        var b = new byte[(h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3]];
        await s.ReadExactlyAsync(b);
        return b;
    }
}
