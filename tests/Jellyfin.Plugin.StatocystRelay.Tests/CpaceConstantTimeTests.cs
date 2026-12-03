using System.Diagnostics;
using System.Numerics;
using System.Security.Cryptography;
using Jellyfin.Plugin.StatocystRelay.Pairing;
using Xunit;

namespace Jellyfin.Plugin.StatocystRelay.Tests;

/// <summary>The constant-time Elligator2 must agree with the draft's BigInteger formulation, and not leak through timing.</summary>
public class CpaceConstantTimeTests
{
    private static readonly BigInteger P = (BigInteger.One << 255) - 19;

    // Reference (variable-time) implementation straight from the draft; test-only.
    private static byte[] ReferenceElligator2(byte[] h32)
    {
        BigInteger Mod(BigInteger x) => ((x % P) + P) % P;
        BigInteger Inv0(BigInteger x) => BigInteger.ModPow(Mod(x), P - 2, P);
        var r = new BigInteger(h32, isUnsigned: true, isBigEndian: false);
        var a = new BigInteger(486662);
        var v = Mod(-a * Inv0(1 + (2 * r * r)));
        var e = BigInteger.ModPow(Mod((v * v * v) + (a * v * v) + v), (P - 1) / 2, P);
        BigInteger eps = e == P - 1 ? -1 : e;
        var u = Mod((eps * v) - ((1 - eps) * a * Inv0(2)));
        var b = u.ToByteArray(isUnsigned: true, isBigEndian: false);
        var o = new byte[32];
        Array.Copy(b, o, b.Length);
        return o;
    }

    private static byte[] Ct(byte[] h) => FieldCt.Elligator2(FieldCt.Unpack(h));

    [Fact]
    public void MatchesReferenceOnRandomAndEdgeInputs()
    {
        var inputs = new List<byte[]> { new byte[32] };
        var ones = new byte[32];
        Array.Fill(ones, (byte)0xff);
        ones[31] = 0x7f;
        inputs.Add(ones);
        var one = new byte[32];
        one[0] = 1;
        inputs.Add(one);
        var pm = P.ToByteArray(isUnsigned: true, isBigEndian: false); // p itself and p+1..: non-canonical encodings of small values
        var pb = new byte[32];
        Array.Copy(pm, pb, pm.Length);
        inputs.Add(pb);
        var pb1 = (byte[])pb.Clone();
        pb1[0]++;
        inputs.Add(pb1);
        for (int i = 0; i < 300; i++)
        {
            var h = RandomNumberGenerator.GetBytes(32);
            h[31] &= 0x7f;
            inputs.Add(h);
        }

        foreach (var h in inputs)
        {
            Assert.Equal(Convert.ToHexString(ReferenceElligator2(h)), Convert.ToHexString(Ct(h)));
        }
    }

    [Fact]
    public void LegendreAndInverseAreCorrect()
    {
        var x = RandomNumberGenerator.GetBytes(32);
        x[31] &= 0x7f;
        var fx = FieldCt.Unpack(x);
        var inv = FieldCt.Inv0(fx);
        Assert.Equal(1, new BigInteger(FieldCt.Pack(FieldCt.Mul(fx, inv)), isUnsigned: true, isBigEndian: false));
        Assert.Equal(BigInteger.Zero, new BigInteger(FieldCt.Pack(FieldCt.Inv0(FieldCt.FromInt(0))), isUnsigned: true, isBigEndian: false));
        Assert.Equal(BigInteger.Zero, new BigInteger(FieldCt.Pack(FieldCt.Legendre(FieldCt.FromInt(0))), isUnsigned: true, isBigEndian: false));
        var sq = FieldCt.Sqr(fx);
        Assert.Equal(1, new BigInteger(FieldCt.Pack(FieldCt.Legendre(sq)), isUnsigned: true, isBigEndian: false));
    }

    [Fact]
    public void X25519ZeroOutputIsRejected()
    {
        var y = RandomNumberGenerator.GetBytes(32);
        Assert.Throws<CryptographicException>(() => Cpace.X25519Mult(y, new byte[32])); // u = 0 has order 2: shared value is zero
    }

    // ---- dudect-style timing smoke test (opt-in: STATOCYST_TIMING_TESTS=1) ----

    private static double WelchT(List<double> a, List<double> b)
    {
        double Mean(List<double> x) => x.Average();
        double Var(List<double> x, double m) => x.Sum(v => (v - m) * (v - m)) / (x.Count - 1);
        double ma = Mean(a), mb = Mean(b);
        return (ma - mb) / Math.Sqrt((Var(a, ma) / a.Count) + (Var(b, mb) / b.Count));
    }

    // Measures fixed-class vs random-class inputs, interleaved, with the slowest 10% cropped (dudect's outlier handling).
    internal static double Measure(Func<byte[], object?> f, byte[] fixedInput, Func<byte[]> random, int n)
    {
        var rnd = new Random(12345);
        var cls0 = new List<double>(n);
        var cls1 = new List<double>(n);
        for (int i = 0; i < 200; i++)
        {
            f(fixedInput); // warm up JIT
        }

        for (int i = 0; i < 2 * n; i++)
        {
            bool c = rnd.Next(2) == 0;
            var input = c ? fixedInput : random();
            long t0 = Stopwatch.GetTimestamp();
            f(input);
            long t1 = Stopwatch.GetTimestamp();
            (c ? cls0 : cls1).Add(t1 - t0);
        }

        // Crop the slowest 10% of the pooled measurements (scheduler/GC spikes), as dudect does.
        var pooled = cls0.Concat(cls1).OrderBy(v => v).ToList();
        double cut = pooled[(int)(pooled.Count * 0.9)];
        return WelchT(cls0.Where(v => v <= cut).ToList(), cls1.Where(v => v <= cut).ToList());
    }

    private static bool TimingEnabled => Environment.GetEnvironmentVariable("STATOCYST_TIMING_TESTS") == "1";

    [Fact]
    public void ElligatorTimingDoesNotDependOnInput()
    {
        if (!TimingEnabled)
        {
            return;
        }

        // Fixed all-zero input (r = 0: the edge of the map) against uniformly random inputs.
        double worst = 0;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            double t = Math.Abs(Measure(Ct, new byte[32], () => { var h = RandomNumberGenerator.GetBytes(32); h[31] &= 0x7f; return h; }, 3000));
            worst = t;
            if (t < 10)
            {
                break; // a real leak shows up in every attempt; scheduler noise does not
            }
        }

        Assert.True(worst < 10, "timing difference |t| = " + worst);
    }

    [Fact]
    public void TimingHarnessDetectsAKnownLeak()
    {
        if (!TimingEnabled)
        {
            return;
        }

        var secret = new byte[2048];
        var fixedInput = new byte[2048]; // equals the secret: early-exit compare runs to the end
        var rnd = new Random(7);
        double t = Math.Abs(Measure(
            b =>
            {
                for (int i = 0; i < secret.Length; i++)
                {
                    if (secret[i] != b[i])
                    {
                        return false;
                    }
                }

                return true;
            },
            fixedInput,
            () => { var x = new byte[2048]; rnd.NextBytes(x); return x; },
            3000));
        Assert.True(t > 10, "harness failed to detect a leaky comparison, |t| = " + t);
    }
}
