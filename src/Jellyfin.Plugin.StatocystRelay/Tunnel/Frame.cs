using System.Buffers.Binary;

namespace Jellyfin.Plugin.StatocystRelay.Tunnel;

/// <summary>Frame types of the tunnel protocol v1.</summary>
public enum FrameType : byte
{
    Hello = 1,
    Open = 2,
    Data = 3,
    End = 4,
    Rst = 5,
    Credit = 6,
    Ctrl = 7,
    Ping = 8,
    Pong = 9,
}

/// <summary>One tunnel frame: type:u8 | streamId:u32 | length:u32 | payload (big endian).</summary>
public readonly record struct Frame(FrameType Type, uint StreamId, byte[] Payload)
{
    public const int HeaderLength = 9;
    public const int MaxData = 64 * 1024;
    public const int MaxPayload = 64 * 1024;
    public const int InitialWindow = 256 * 1024;

    public static byte[] Encode(FrameType type, uint streamId, ReadOnlySpan<byte> payload)
    {
        if (payload.Length > MaxPayload)
        {
            throw new ArgumentException("payload too large", nameof(payload));
        }

        var b = new byte[HeaderLength + payload.Length];
        b[0] = (byte)type;
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(1), streamId);
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(5), (uint)payload.Length);
        payload.CopyTo(b.AsSpan(HeaderLength));
        return b;
    }

    /// <summary>Reads one frame; returns null on clean EOF at a frame boundary.</summary>
    public static async Task<Frame?> ReadAsync(Stream s, CancellationToken ct)
    {
        var h = new byte[HeaderLength];
        int got = await ReadFullAsync(s, h, ct).ConfigureAwait(false);
        if (got == 0)
        {
            return null;
        }

        if (got < HeaderLength)
        {
            throw new EndOfStreamException("truncated frame header");
        }

        var type = (FrameType)h[0];
        if (type < FrameType.Hello || type > FrameType.Pong)
        {
            throw new InvalidDataException($"unknown frame type {h[0]}");
        }

        uint id = BinaryPrimitives.ReadUInt32BigEndian(h.AsSpan(1));
        uint len = BinaryPrimitives.ReadUInt32BigEndian(h.AsSpan(5));
        if (len > MaxPayload)
        {
            throw new InvalidDataException("frame payload too large");
        }

        var p = new byte[len];
        if (len > 0 && await ReadFullAsync(s, p, ct).ConfigureAwait(false) < len)
        {
            throw new EndOfStreamException("truncated frame payload");
        }

        return new Frame(type, id, p);
    }

    public static byte[] CreditPayload(uint n)
    {
        var b = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(b, n);
        return b;
    }

    public static uint ParseCredit(byte[] p)
    {
        if (p.Length != 4)
        {
            throw new InvalidDataException("bad CREDIT payload");
        }

        return BinaryPrimitives.ReadUInt32BigEndian(p);
    }

    private static async Task<int> ReadFullAsync(Stream s, byte[] buf, CancellationToken ct)
    {
        int total = 0;
        while (total < buf.Length)
        {
            int n = await s.ReadAsync(buf.AsMemory(total), ct).ConfigureAwait(false);
            if (n == 0)
            {
                break;
            }

            total += n;
        }

        return total;
    }
}
