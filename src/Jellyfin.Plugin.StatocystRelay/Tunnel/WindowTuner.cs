using System.Diagnostics;

namespace Jellyfin.Plugin.StatocystRelay.Tunnel;

/// <summary>Flow-control options of one mux (see docs: windows are receive windows of this side).</summary>
public sealed record MuxOptions
{
    /// <summary>Gets the receive window at stream start. Values above <see cref="Frame.InitialWindow"/> are announced with a CREDIT.</summary>
    public int InitialWindow { get; init; } = Frame.InitialWindow;

    /// <summary>Gets the largest adaptive window per stream (&lt;= InitialWindow disables adaptation).</summary>
    public int MaxWindow { get; init; } = 4 << 20;

    /// <summary>Gets the cap on the sum of all stream receive windows of the tunnel.</summary>
    public int TunnelWindowCap { get; init; } = 16 << 20;
}

/// <summary>
/// BDP-style receive window tuner: each measurement epoch (about one RTT) a window-limited sender delivers roughly one
/// window of bytes, so the window doubles (target = 2 x bytes-per-RTT) up to the cap. Idle/app-limited streams never grow.
/// </summary>
internal sealed class WindowTuner
{
    private readonly int _max;
    private readonly Func<TimeSpan> _rtt;
    private long _epochStart;
    private long _epochBytes;

    public WindowTuner(int max, Func<TimeSpan> rtt)
    {
        _max = max;
        _rtt = rtt;
    }

    /// <summary>Records <paramref name="n"/> received bytes; returns the desired window or 0 for no change.</summary>
    public int OnBytes(int n, int cur, long nowTimestamp)
    {
        var rtt = _rtt();
        if (rtt <= TimeSpan.Zero)
        {
            return 0;
        }

        if (_epochStart == 0)
        {
            _epochStart = nowTimestamp;
        }

        _epochBytes += n;
        var el = Stopwatch.GetElapsedTime(_epochStart, nowTimestamp);
        if (el < rtt)
        {
            return 0;
        }

        long bytes = _epochBytes;
        _epochStart = nowTimestamp;
        _epochBytes = 0;
        double bdp = bytes * (rtt.TotalSeconds / el.TotalSeconds);
        long target = (long)(2 * bdp);
        if (bytes < cur / 2 || target <= cur)
        {
            return 0;
        }

        return (int)Math.Min(target, _max);
    }
}

/// <summary>Per-tunnel cap on the sum of stream receive windows.</summary>
internal sealed class WindowBudget
{
    private readonly int _cap;
    private int _used;

    public WindowBudget(int cap) => _cap = cap;

    public int Used => Volatile.Read(ref _used);

    /// <summary>Reserves up to <paramref name="n"/> bytes (possibly fewer) and returns what was reserved.</summary>
    public int ReserveUpTo(int n)
    {
        lock (this)
        {
            if (_cap > 0 && _used + n > _cap)
            {
                n = Math.Max(0, _cap - _used);
            }

            _used += n;
            return n;
        }
    }

    public void Release(int n)
    {
        lock (this)
        {
            _used -= n;
        }
    }
}
