using System.Security.Cryptography;
using System.Text.Json;
using Jellyfin.Plugin.StatocystRelay.Pairing;
using Xunit;

namespace Jellyfin.Plugin.StatocystRelay.Tests;

/// <summary>Reproduces the shared CPace vectors (draft-20 Appendix B.1 and the Statocyst cases) byte for byte.</summary>
public class CpaceVectorTests
{
    private static readonly JsonElement V = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "vectors", "vectors.json"))).RootElement;

    private static byte[] U(string h) => Convert.FromHexString(h);

    private static void Check(JsonElement c, byte[] ci)
    {
        string S(string k) => c.GetProperty(k).GetString()!;
        string O(string k) => c.GetProperty("out").GetProperty(k).GetString()!;
        var prs = U(S("prs_hex"));
        var sid = U(S("sid"));
        var adA = U(S("adA"));
        var adB = U(S("adB"));
        var ya = U(S("ya"));
        var yb = U(S("yb"));
        Assert.Equal(O("gen_str"), Cpace.Hex(Cpace.GeneratorString(prs, ci, sid)));
        Assert.Equal(O("g"), Cpace.Hex(Cpace.CalculateGenerator(prs, ci, sid)));
        var sa = Cpace.Share(prs, ci, sid, ya);
        var sb = Cpace.Share(prs, ci, sid, yb);
        Assert.Equal(O("Ya"), Cpace.Hex(sa));
        Assert.Equal(O("Yb"), Cpace.Hex(sb));
        var a = Cpace.Derive(sid, ya, sb, sa, adA, sb, adB);
        var b = Cpace.Derive(sid, yb, sa, sa, adA, sb, adB);
        Assert.Equal(O("isk"), Cpace.Hex(a.Isk));
        Assert.Equal(O("isk"), Cpace.Hex(b.Isk));
        Assert.Equal(O("mac_key"), Cpace.Hex(a.MacKey));
        Assert.Equal(O("Ta"), Cpace.Hex(Cpace.Tag(a.MacKey, sa, adA)));
        Assert.Equal(O("Tb"), Cpace.Hex(Cpace.Tag(a.MacKey, sb, adB)));
    }

    [Fact]
    public void DraftAppendixB1() => Check(V.GetProperty("draft_vector"), U(V.GetProperty("draft_vector").GetProperty("ci").GetString()!));

    [Fact]
    public void StatocystCases()
    {
        foreach (var c in V.GetProperty("cases").EnumerateArray())
        {
            Assert.Equal(c.GetProperty("ci").GetString(), Cpace.Hex(Cpace.CiFor(U(c.GetProperty("cb").GetString()!))));
            Check(c, U(c.GetProperty("ci").GetString()!));
        }
    }

    [Fact]
    public void NegativeScenarios()
    {
        var bs = V.GetProperty("base");
        string Pick(JsonElement n, string who, string k) => n.TryGetProperty(who, out var w) && w.TryGetProperty(k, out var v) ? v.GetString()! : bs.GetProperty(k).GetString()!;
        string? Opt(JsonElement n, string who, string k) => n.TryGetProperty(who, out var w) && w.TryGetProperty(k, out var v) ? v.GetString() : null;
        int count = 0;
        foreach (var n in V.GetProperty("negatives").EnumerateArray())
        {
            count++;
            string name = n.GetProperty("name").GetString()!;
            string expect = n.GetProperty("expect").GetString()!;
            var ini = new TestInitiator(Pick(n, "a", "prs"), U(Pick(n, "a", "cb")), U(Pick(n, "a", "sid")), U(Pick(n, "a", "device_fp")), Opt(n, "a", "expect_plugin") is { } ep ? U(ep) : null, U(Pick(n, "a", "ya")));
            var rsp = new CpaceResponder(Pick(n, "b", "prs"), U(Pick(n, "b", "cb")), U(Pick(n, "b", "sid")), U(Pick(n, "b", "plugin_id")), U(Pick(n, "b", "yb")));
            string res;
            var m1 = ini.Msg1();
            n.TryGetProperty("tamper", out var tp);
            if (n.TryGetProperty("tamper", out _) && tp.TryGetProperty("adA", out var ta))
            {
                m1 = Cpace.Cat(m1[..33], U(ta.GetString()!));
            }

            if (n.TryGetProperty("replay", out _))
            {
                var h = new TestInitiator(bs.GetProperty("prs").GetString()!, U(bs.GetProperty("cb").GetString()!), U(bs.GetProperty("sid").GetString()!), U(bs.GetProperty("device_fp").GetString()!), null, U(bs.GetProperty("ya").GetString()!));
                var hr = new CpaceResponder(bs.GetProperty("prs").GetString()!, U(bs.GetProperty("cb").GetString()!), U(bs.GetProperty("sid").GetString()!), U(bs.GetProperty("plugin_id").GetString()!), U(bs.GetProperty("yb").GetString()!));
                var rec1 = h.Msg1();
                var rec3 = h.OnMsg2(hr.OnMsg1(rec1)).Msg3;
                rsp.OnMsg1(rec1);
                try
                {
                    rsp.OnMsg3(rec3);
                    res = "ok";
                }
                catch (CryptographicException)
                {
                    res = "responder_rejects_ta";
                }
            }
            else
            {
                var m2 = rsp.OnMsg1(m1);
                if (n.TryGetProperty("tamper", out _) && tp.TryGetProperty("adB", out var tb))
                {
                    m2 = Cpace.Cat(m2[..33], U(tb.GetString()!), m2[65..]);
                }

                try
                {
                    var m3 = ini.OnMsg2(m2).Msg3;
                    try
                    {
                        rsp.OnMsg3(m3);
                        res = "ok";
                    }
                    catch (CryptographicException)
                    {
                        res = "responder_rejects_ta";
                    }
                }
                catch (CryptographicException ex)
                {
                    res = ex.Message.Contains("identity", StringComparison.Ordinal) ? "initiator_rejects_identity" : "initiator_rejects_tb";
                    if (n.GetProperty("also_responder_rejects_ta").GetBoolean())
                    {
                        var mk = Cpace.Derive(U(Pick(n, "a", "sid")), U(Pick(n, "a", "ya")), m2[1..33], m1[1..33], m1[33..], m2[1..33], m2[33..65]).MacKey;
                        Assert.Throws<CryptographicException>(() => rsp.OnMsg3(Cpace.Cat(new byte[] { 3 }, Cpace.Tag(mk, m1[1..33], m1[33..]))));
                    }
                }
            }

            Assert.True(res == expect, $"{name}: {res} != {expect}");
        }

        Assert.True(count >= 8);
    }
}
