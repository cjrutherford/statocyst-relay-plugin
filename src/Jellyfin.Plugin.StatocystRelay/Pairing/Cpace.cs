// CPace-X25519-SHA512 (draft-irtf-cfrg-cpace-20) with Statocyst key confirmation: responder side.
// Ported from spikes/s2-pake/dotnet/Pake.cs; pinned by the draft's Appendix B.1 vector and the shared vectors.json.
// X25519 comes from BouncyCastle (the BCL has none); the Elligator2 map is plain BigInteger field math.
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Math.EC.Rfc7748;

namespace Jellyfin.Plugin.StatocystRelay.Pairing;

/// <summary>CPace primitives shared by both roles (the app implements the initiator).</summary>
public static class Cpace
{
    private static readonly BigInteger P = (BigInteger.One << 255) - 19;
    private static readonly byte[] Dsi = Encoding.ASCII.GetBytes("CPace255");

    /// <summary>Lower-case hex.</summary>
    /// <param name="b">Bytes.</param>
    /// <returns>Hex string.</returns>
    public static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

    /// <summary>Concatenates byte arrays.</summary>
    /// <param name="a">Arrays.</param>
    /// <returns>The concatenation.</returns>
    public static byte[] Cat(params byte[][] a) => a.SelectMany(x => x).ToArray();

    /// <summary>ASCII bytes.</summary>
    /// <param name="s">String.</param>
    /// <returns>Bytes.</returns>
    public static byte[] Ascii(string s) => Encoding.ASCII.GetBytes(s);

    /// <summary>LEB128 length prefix (draft prepend_len).</summary>
    /// <param name="d">Data.</param>
    /// <returns>Length-prefixed data.</returns>
    public static byte[] PrependLen(byte[] d)
    {
        var o = new List<byte>();
        int n = d.Length;
        for (; ; )
        {
            o.Add((byte)(n < 128 ? n : (n & 0x7f) + 0x80));
            n >>= 7;
            if (n == 0)
            {
                break;
            }
        }

        o.AddRange(d);
        return o.ToArray();
    }

    /// <summary>Length-prefixed concatenation (draft lv_cat).</summary>
    /// <param name="a">Parts.</param>
    /// <returns>Result.</returns>
    public static byte[] LvCat(params byte[][] a) => Cat(a.Select(PrependLen).ToArray());

    /// <summary>The generator string of draft section 6.</summary>
    /// <param name="prs">Password.</param>
    /// <param name="ci">Channel identifier.</param>
    /// <param name="sid">Session id.</param>
    /// <param name="sIn">Hash input block size.</param>
    /// <returns>Generator string.</returns>
    public static byte[] GeneratorString(byte[] prs, byte[] ci, byte[] sid, int sIn = 128)
    {
        int zpad = Math.Max(0, sIn - PrependLen(prs).Length - PrependLen(Dsi).Length - 1);
        return LvCat(Dsi, prs, new byte[zpad], ci, sid);
    }

    private static BigInteger Mod(BigInteger x)
    {
        var r = x % P;
        return r < 0 ? r + P : r;
    }

    private static BigInteger Inv0(BigInteger x) => BigInteger.ModPow(Mod(x), P - 2, P);

    private static BigInteger Elligator2(BigInteger r)
    {
        var a = new BigInteger(486662);
        var v = Mod(-a * Inv0(1 + (2 * r * r)));
        var e = BigInteger.ModPow(Mod((v * v * v) + (a * v * v) + v), (P - 1) / 2, P);
        BigInteger eps = e == P - 1 ? -1 : e;
        return Mod((eps * v) - ((1 - eps) * a * Inv0(2)));
    }

    private static byte[] Int2Le(BigInteger x)
    {
        var b = x.ToByteArray(isUnsigned: true, isBigEndian: false);
        var o = new byte[32];
        Array.Copy(b, o, b.Length);
        return o;
    }

    /// <summary>Computes the password-derived generator (u coordinate).</summary>
    /// <param name="prs">Password.</param>
    /// <param name="ci">Channel identifier.</param>
    /// <param name="sid">Session id.</param>
    /// <returns>32-byte generator.</returns>
    public static byte[] CalculateGenerator(byte[] prs, byte[] ci, byte[] sid)
    {
        var h = SHA512.HashData(GeneratorString(prs, ci, sid))[..32];
        h[31] &= 0x7f;
        return Int2Le(Elligator2(new BigInteger(h, isUnsigned: true, isBigEndian: false)));
    }

    /// <summary>X25519 scalar multiplication; rejects an all-zero (low order) result.</summary>
    /// <param name="k">Scalar.</param>
    /// <param name="u">Point.</param>
    /// <returns>Shared value.</returns>
    public static byte[] X25519Mult(byte[] k, byte[] u)
    {
        var r = new byte[32];
        X25519.ScalarMult(k, 0, u, 0, r, 0);
        if (r.All(b => b == 0))
        {
            throw new CryptographicException("low-order point");
        }

        return r;
    }

    /// <summary>Channel identifier from the RFC 9266 exporter value.</summary>
    /// <param name="cb">32-byte tls-exporter value.</param>
    /// <returns>CI.</returns>
    public static byte[] CiFor(byte[] cb) => LvCat(Ascii("statocyst-relay/pair/v1"), cb);

    /// <summary>Session id agreed from the 4-character lookup part of the code.</summary>
    /// <param name="lookup">Normalised lookup part (4 upper-case characters).</param>
    /// <returns>16 bytes.</returns>
    public static byte[] SidFor(string lookup) => SHA256.HashData(Ascii("statocyst-relay/pair/sid/v1" + lookup))[..16];

    /// <summary>Computes a public share Y = X25519(y, generator).</summary>
    /// <param name="prs">Password.</param>
    /// <param name="ci">CI.</param>
    /// <param name="sid">Session id.</param>
    /// <param name="y">Ephemeral scalar.</param>
    /// <returns>Share.</returns>
    public static byte[] Share(byte[] prs, byte[] ci, byte[] sid, byte[] y) => X25519Mult(y, CalculateGenerator(prs, ci, sid));

    /// <summary>Derives ISK and the confirmation MAC key.</summary>
    /// <param name="sid">Session id.</param>
    /// <param name="y">Own scalar.</param>
    /// <param name="peerY">Peer share.</param>
    /// <param name="ya">Initiator share.</param>
    /// <param name="adA">Initiator identity.</param>
    /// <param name="yb">Responder share.</param>
    /// <param name="adB">Responder identity.</param>
    /// <returns>ISK and MAC key.</returns>
    public static (byte[] Isk, byte[] MacKey) Derive(byte[] sid, byte[] y, byte[] peerY, byte[] ya, byte[] adA, byte[] yb, byte[] adB)
    {
        var k = X25519Mult(y, peerY);
        var isk = SHA512.HashData(Cat(LvCat(Cat(Dsi, Ascii("_ISK")), sid, k), LvCat(ya, adA), LvCat(yb, adB)));
        var mk = SHA512.HashData(Cat(Ascii("CPaceMac"), sid, isk));
        return (isk, mk);
    }

    /// <summary>Key confirmation tag.</summary>
    /// <param name="macKey">MAC key.</param>
    /// <param name="y">Share.</param>
    /// <param name="ad">Identity.</param>
    /// <returns>HMAC-SHA256 tag.</returns>
    public static byte[] Tag(byte[] macKey, byte[] y, byte[] ad) => HMACSHA256.HashData(macKey, LvCat(y, ad));

    /// <summary>Constant-time equality.</summary>
    /// <param name="a">A.</param>
    /// <param name="b">B.</param>
    /// <returns>True if equal.</returns>
    public static bool Eq(byte[] a, byte[] b) => CryptographicOperations.FixedTimeEquals(a, b);
}

/// <summary>Responder (plugin) side of the CPace exchange. One instance per session.</summary>
public sealed class CpaceResponder
{
    private readonly byte[] _prs;
    private readonly byte[] _ci;
    private readonly byte[] _sid;
    private readonly byte[] _adB;
    private readonly byte[] _y;
    private byte[] _ya = Array.Empty<byte>();
    private byte[] _adA = Array.Empty<byte>();
    private byte[] _yb = Array.Empty<byte>();
    private byte[] _mk = Array.Empty<byte>();

    /// <summary>Initializes a new instance of the <see cref="CpaceResponder"/> class.</summary>
    /// <param name="secret">The 6 secret characters.</param>
    /// <param name="channelBinding">The 32-byte tls-exporter value.</param>
    /// <param name="sid">Session id.</param>
    /// <param name="pluginId">SHA-256 of the plugin identity SPKI.</param>
    /// <param name="y">Fixed scalar (tests only).</param>
    public CpaceResponder(string secret, byte[] channelBinding, byte[] sid, byte[] pluginId, byte[]? y = null)
    {
        _prs = Cpace.Ascii(secret);
        _ci = Cpace.CiFor(channelBinding);
        _sid = sid;
        _adB = pluginId;
        _y = y ?? RandomNumberGenerator.GetBytes(32);
    }

    /// <summary>Processes message 1 and returns message 2.</summary>
    /// <param name="m">Message 1 (65 bytes).</param>
    /// <returns>Message 2 (97 bytes).</returns>
    public byte[] OnMsg1(byte[] m)
    {
        if (m.Length != 65 || m[0] != 1)
        {
            throw new InvalidDataException("bad msg1");
        }

        _ya = m[1..33];
        _adA = m[33..];
        _yb = Cpace.Share(_prs, _ci, _sid, _y);
        _mk = Cpace.Derive(_sid, _y, _ya, _ya, _adA, _yb, _adB).MacKey;
        return Cpace.Cat(new byte[] { 2 }, _yb, _adB, Cpace.Tag(_mk, _yb, _adB));
    }

    /// <summary>Verifies message 3 (initiator confirmation).</summary>
    /// <param name="m">Message 3 (33 bytes).</param>
    /// <returns>The authenticated device identity (SHA-256 of its public key SPKI).</returns>
    public byte[] OnMsg3(byte[] m)
    {
        if (m.Length != 33 || m[0] != 3)
        {
            throw new InvalidDataException("bad msg3");
        }

        if (!Cpace.Eq(Cpace.Tag(_mk, _ya, _adA), m[1..]))
        {
            throw new CryptographicException("initiator confirmation failed");
        }

        return _adA;
    }
}
