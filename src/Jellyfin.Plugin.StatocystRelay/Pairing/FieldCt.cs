// Constant-time GF(2^255-19) arithmetic for the CPace Elligator2 map. The generator derivation takes the (secret)
// pairing code as input, so no branch, index or early exit may depend on it. Representation: 16 limbs of 16 bits in
// long[], the TweetNaCl layout. All loops are over public bounds and all exponents are fixed public constants.
// BigInteger is deliberately not used here (variable-time ModPow/division).
namespace Jellyfin.Plugin.StatocystRelay.Pairing;

/// <summary>Constant-time field arithmetic and the X25519 Elligator2 map (draft-irtf-cfrg-cpace-20 A.5, Z = 2).</summary>
internal static class FieldCt
{
    private const long ACurve = 486662;
    private const long AHalf = 243331;

    /// <summary>Decodes 32 little-endian bytes (bit 255 ignored) into limbs.</summary>
    /// <param name="b">Input bytes.</param>
    /// <returns>Field element.</returns>
    internal static long[] Unpack(ReadOnlySpan<byte> b)
    {
        var o = new long[16];
        for (int i = 0; i < 16; i++)
        {
            o[i] = b[2 * i] + ((long)b[(2 * i) + 1] << 8);
        }

        o[15] &= 0x7fff;
        return o;
    }

    /// <summary>Encodes the fully reduced value as 32 little-endian bytes.</summary>
    /// <param name="n">Field element.</param>
    /// <returns>Canonical encoding.</returns>
    internal static byte[] Pack(long[] n)
    {
        var t = (long[])n.Clone();
        var m = new long[16];
        Carry(t);
        Carry(t);
        Carry(t);
        for (int j = 0; j < 2; j++)
        {
            m[0] = t[0] - 0xffed;
            for (int i = 1; i < 15; i++)
            {
                m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
                m[i - 1] &= 0xffff;
            }

            m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
            long b = (m[15] >> 16) & 1;
            m[14] &= 0xffff;
            Select(t, m, 1 - b);
        }

        var o = new byte[32];
        for (int i = 0; i < 16; i++)
        {
            o[2 * i] = (byte)(t[i] & 0xff);
            o[(2 * i) + 1] = (byte)(t[i] >> 8);
        }

        return o;
    }

    internal static long[] FromInt(long v)
    {
        var o = new long[16];
        o[0] = v;
        return o;
    }

    internal static long[] Add(long[] a, long[] b)
    {
        var o = new long[16];
        for (int i = 0; i < 16; i++)
        {
            o[i] = a[i] + b[i];
        }

        return o;
    }

    internal static long[] Sub(long[] a, long[] b)
    {
        var o = new long[16];
        for (int i = 0; i < 16; i++)
        {
            o[i] = a[i] - b[i];
        }

        return o;
    }

    internal static long[] Mul(long[] a, long[] b)
    {
        var t = new long[31];
        for (int i = 0; i < 16; i++)
        {
            for (int j = 0; j < 16; j++)
            {
                t[i + j] += a[i] * b[j];
            }
        }

        for (int i = 0; i < 15; i++)
        {
            t[i] += 38 * t[i + 16];
        }

        var o = new long[16];
        Array.Copy(t, o, 16);
        Carry(o);
        Carry(o);
        return o;
    }

    internal static long[] Sqr(long[] a) => Mul(a, a);

    /// <summary>Raises <paramref name="x"/> to a fixed public exponent whose bits (from <paramref name="topBit"/> - 1 down to 0) come from <paramref name="bit"/>; the top bit is assumed set.</summary>
    /// <param name="x">Base.</param>
    /// <param name="topBit">Index of the highest set bit of the exponent.</param>
    /// <param name="bit">Public exponent bit predicate.</param>
    /// <returns>x to the exponent.</returns>
    private static long[] PowFixed(long[] x, int topBit, Func<int, bool> bit)
    {
        var c = (long[])x.Clone();
        for (int a = topBit - 1; a >= 0; a--)
        {
            c = Sqr(c);
            if (bit(a))
            {
                c = Mul(c, x);
            }
        }

        return c;
    }

    /// <summary>x^(p-2) (0 maps to 0).</summary>
    /// <param name="x">Element.</param>
    /// <returns>Inverse, or 0.</returns>
    internal static long[] Inv0(long[] x) => PowFixed(x, 254, a => a is not 2 and not 4);

    /// <summary>x^((p-1)/2) = x^(2^254-10): 1 for non-zero squares, p-1 for non-squares, 0 for 0.</summary>
    /// <param name="x">Element.</param>
    /// <returns>Legendre symbol as a field element.</returns>
    internal static long[] Legendre(long[] x) => PowFixed(x, 253, a => a >= 4 || a == 2 || a == 1);

    /// <summary>The Elligator2 map as a branch-free field expression: u = e*v - (1-e)*A/2 with v = -A/(1+2r^2) and e = legendre(v^3+Av^2+v).</summary>
    /// <param name="r">Field element (the 255-bit hash output).</param>
    /// <returns>Canonical 32-byte little-endian u coordinate.</returns>
    internal static byte[] Elligator2(long[] r)
    {
        var a = FromInt(ACurve);
        var one = FromInt(1);
        var d = Add(one, Add(Sqr(r), Sqr(r)));
        var v = Sub(FromInt(0), Mul(Inv0(d), a));
        var v2 = Sqr(v);
        var w = Add(Add(Mul(v2, v), Mul(a, v2)), v);
        var e = Legendre(w);
        var u = Sub(Mul(e, v), Mul(Sub(one, e), FromInt(AHalf)));
        return Pack(u);
    }

    // Swaps p and q when b == 1, without branching.
    private static void Select(long[] p, long[] q, long b)
    {
        long c = ~(b - 1);
        for (int i = 0; i < 16; i++)
        {
            long t = c & (p[i] ^ q[i]);
            p[i] ^= t;
            q[i] ^= t;
        }
    }

    private static void Carry(long[] o)
    {
        for (int i = 0; i < 16; i++)
        {
            o[i] += 1L << 16;
            long c = o[i] >> 16;
            // limb 15 wraps into limb 0 with the factor 38 (2^256 = 38 mod p); the mask makes it branch-free.
            long wrap = i == 15 ? 1 : 0;
            o[(i + 1) * (i < 15 ? 1 : 0)] += c - 1 + (37 * (c - 1) * wrap);
            o[i] -= c << 16;
        }
    }
}
