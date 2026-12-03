using System.Diagnostics;
using Jellyfin.Plugin.StatocystRelay.Connector;
using Jellyfin.Plugin.StatocystRelay.Devices;
using Jellyfin.Plugin.StatocystRelay.Pairing;
using Xunit;

namespace Jellyfin.Plugin.StatocystRelay.Tests;

/// <summary>Regression tests for the slice 3.4 internal security review.</summary>
public class ReviewHardeningTests
{
    private sealed class Clock
    {
        public DateTimeOffset Now = new(2026, 12, 2, 12, 0, 0, TimeSpan.Zero);

        public DateTimeOffset Get() => Now;
    }

    [Fact]
    public void UnarmedManagerRefusesEveryAttempt()
    {
        var m = new PairingCodeManager { RequireArming = true };
        Assert.Null(m.BeginAttempt());
        m.Arm();
        Assert.NotNull(m.BeginAttempt());
    }

    [Fact]
    public void ArmingExpiresAfterOneCodeLifetime()
    {
        var c = new Clock();
        var m = new PairingCodeManager(c.Get) { RequireArming = true };
        m.Arm();
        c.Now += TimeSpan.FromMinutes(9);
        Assert.NotNull(m.BeginAttempt());
        c.Now += TimeSpan.FromMinutes(2);
        Assert.Null(m.BeginAttempt());
    }

    [Fact]
    public void LockoutDisarmsAndBacksOffExponentially()
    {
        var c = new Clock();
        var m = new PairingCodeManager(c.Get, maxAttempts: 3) { RequireArming = true };
        m.Arm();
        for (int i = 0; i < 3; i++)
        {
            Assert.NotNull(m.BeginAttempt());
        }

        Assert.Equal(1, m.Lockouts);

        // Rotation does not give the attacker a fresh budget: disarmed, then cooling down.
        Assert.Null(m.BeginAttempt());
        m.Arm();
        Assert.Null(m.BeginAttempt());
        c.Now += TimeSpan.FromSeconds(31);
        m.Arm();
        for (int i = 0; i < 3; i++)
        {
            Assert.NotNull(m.BeginAttempt());
        }

        Assert.Equal(2, m.Lockouts);
        c.Now += TimeSpan.FromSeconds(31);
        m.Arm();
        Assert.Null(m.BeginAttempt()); // second lockout waits 60 s
        c.Now += TimeSpan.FromSeconds(30);
        m.Arm();
        Assert.NotNull(m.BeginAttempt());
    }

    [Fact]
    public void GuessBudgetIsBoundedOverAnHour()
    {
        var c = new Clock();
        var m = new PairingCodeManager(c.Get) { RequireArming = true };
        int tried = 0;
        for (int s = 0; s < 3600; s += 5)
        {
            m.Arm(); // worst case: an admin tab keeps pairing armed the whole time
            while (m.BeginAttempt() is not null)
            {
                tried++;
            }

            c.Now += TimeSpan.FromSeconds(5);
        }

        Assert.True(tried <= 40, $"{tried} guesses in an hour");
    }

    [Fact]
    public void SecretFilesAreCreatedOwnerOnly()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var dir = Path.Combine(Path.GetTempPath(), "relay-perm-" + Guid.NewGuid().ToString("N"));
        try
        {
            _ = CertStore.Open(dir);
            DeviceCa.Open(dir);
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(dir));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(dir, "identity.key")));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(Path.Combine(dir, "device-ca.key")));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void LooseExistingKeyPermissionsAreTightenedOnOpen()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        var dir = Path.Combine(Path.GetTempPath(), "relay-perm-" + Guid.NewGuid().ToString("N"));
        try
        {
            _ = CertStore.Open(dir);

            var key = Path.Combine(dir, "identity.key");
            File.SetUnixFileMode(key, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            _ = CertStore.Open(dir);
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(key));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Theory]
    [InlineData("203.0.113.9", "203.0.113.9")]
    [InlineData("2001:db8::1", "2001:db8::1")]
    [InlineData("::ffff:198.51.100.7", "198.51.100.7")]
    [InlineData("127.0.0.1", null)]
    [InlineData("::1", null)]
    [InlineData("0.0.0.0", null)]
    [InlineData("192.168.1.5", null)]
    [InlineData("10.0.0.1", null)]
    [InlineData("172.20.0.1", null)]
    [InlineData("169.254.1.1", null)]
    [InlineData("fe80::1", null)]
    [InlineData("fd00::1", null)]
    [InlineData("::ffff:127.0.0.1", null)]
    [InlineData("224.0.0.1", null)]
    [InlineData("1.2.3.4\r\nX-Evil: 1", null)]
    [InlineData("not-an-ip", null)]
    [InlineData("", null)]
    [InlineData(null, null)]
    public void ClientIpIsNormalisedOrRefused(string? raw, string? expected) => Assert.Equal(expected, UrlRules.NormalizeClientIp(raw));

    [Theory]
    [InlineData("https://api.example.com", true)]
    [InlineData("https://user:pw@api.example.com", false)]
    [InlineData("https://api.example.com/?x=1", false)]
    [InlineData("https://api.example.com/#f", false)]
    [InlineData("http://api.example.com", false)]
    [InlineData("http://localhost:8080", true)]
    public void BaseUrlRules(string url, bool ok) => Assert.Equal(ok, UrlRules.ValidateBaseUrl(url, out _));

    [Fact]
    public void BrokerUrlRejectsUserInfo()
    {
        Assert.False(UrlRules.ValidateBrokerUrl("wss://u:p@connect.example.com/v1/tunnel", out _));
        Assert.True(UrlRules.ValidateBrokerUrl("wss://connect.example.com/v1/tunnel", out _));
    }

    [Fact]
    public void AlpnPeekSurvivesRandomAndMutatedInput()
    {
        var rng = new Random(12345);
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < 4000; i++)
        {
            var b = new byte[rng.Next(0, 600)];
            rng.NextBytes(b);
            if (b.Length > 5 && i % 2 == 0)
            {
                // Plausible record header so the parser walks deeper.
                b[0] = 22;
                b[1] = 3;
                b[2] = 1;
                b[3] = (byte)(b.Length - 5 >> 8);
                b[4] = (byte)(b.Length - 5);
                if (b.Length > 9)
                {
                    b[5] = 1;
                }
            }

            var r = AlpnPeek.Parse(b);
            Assert.True(Enum.IsDefined(r.Status));
        }

        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(20), "fuzz took too long");
    }

    [Fact]
    public void AlpnPeekOneByteRecordsDoNotHang()
    {
        var big = new byte[AlpnPeek.MaxBytes];
        for (int i = 0; i + 6 <= big.Length; i += 6)
        {
            big[i] = 22;
            big[i + 1] = 3;
            big[i + 2] = 1;
            big[i + 3] = 0;
            big[i + 4] = 1;
            big[i + 5] = 1;
        }

        var sw = Stopwatch.StartNew();
        _ = AlpnPeek.Parse(big);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), $"took {sw.Elapsed}");
    }
}
