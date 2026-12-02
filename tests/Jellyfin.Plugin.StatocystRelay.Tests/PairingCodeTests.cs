using Jellyfin.Plugin.StatocystRelay.Pairing;
using Xunit;

namespace Jellyfin.Plugin.StatocystRelay.Tests;

public class PairingCodeTests
{
    private sealed class Clock
    {
        public DateTimeOffset Now = new(2026, 12, 2, 12, 0, 0, TimeSpan.Zero);

        public DateTimeOffset Get() => Now;
    }

    [Fact]
    public void FormatIsCrockfordXXXXdashXXXXXX()
    {
        var m = new PairingCodeManager();
        for (int i = 0; i < 200; i++)
        {
            var c = m.Rotate();
            Assert.Matches("^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{6}$", c.Display);
            Assert.DoesNotContain("I", c.Display);
            Assert.DoesNotContain("L", c.Display);
            Assert.DoesNotContain("O", c.Display);
            Assert.DoesNotContain("U", c.Display);
        }
    }

    [Fact]
    public void NormalizeAcceptsAliasesAndSeparators()
    {
        Assert.Equal("K7QD2X9PW1", PairingCodeManager.Normalize("k7qd-2x9p wl"));
        Assert.Equal("0113456789", PairingCodeManager.Normalize("OIl3-45 6789"));
        Assert.Null(PairingCodeManager.Normalize("K7QD-M2X9P"));
        Assert.Null(PairingCodeManager.Normalize("K7QD-M2X9PU"));
    }

    [Fact]
    public void SingleUseAndRotatesOnConsume()
    {
        var m = new PairingCodeManager();
        var c = m.BeginAttempt()!;
        Assert.True(m.Consume(c));
        Assert.False(m.Consume(c));
        Assert.NotEqual(c.Display, m.Current.Display);
        Assert.Equal(PairingCode.CodeState.Consumed, c.State);
    }

    [Fact]
    public void ExpiresAfterTenMinutesAndRotates()
    {
        var clk = new Clock();
        var m = new PairingCodeManager(clk.Get);
        var first = m.Current;
        clk.Now += TimeSpan.FromMinutes(9);
        Assert.Same(first, m.Current);
        clk.Now += TimeSpan.FromMinutes(2);
        Assert.False(first.TryBeginAttempt());
        Assert.Equal(PairingCode.CodeState.Expired, first.State);
        var second = m.Current;
        Assert.NotSame(first, second);
        Assert.Equal(PairingCode.CodeState.Active, second.State);
    }

    [Fact]
    public void LocksAfterFiveAttemptsAndRotates()
    {
        var m = new PairingCodeManager();
        var first = m.Current;
        for (int i = 0; i < 4; i++)
        {
            Assert.Same(first, m.BeginAttempt());
            Assert.Same(first, m.Current);
        }

        Assert.Equal(1, first.AttemptsLeft);
        Assert.Same(first, m.BeginAttempt()); // 5th attempt: allowed, locks and rotates
        Assert.Equal(PairingCode.CodeState.Locked, first.State);
        Assert.False(first.TryBeginAttempt());
        Assert.NotSame(first, m.Current);
        Assert.Equal(5, first.Attempts);
        Assert.True(m.Consume(first)); // the fifth may still finish
    }

    [Fact]
    public void AttemptIsCountedWithoutAnyOutcome()
    {
        var m = new PairingCodeManager();
        var c = m.Current;
        m.BeginAttempt();
        Assert.Equal(1, c.Attempts);
    }
}
