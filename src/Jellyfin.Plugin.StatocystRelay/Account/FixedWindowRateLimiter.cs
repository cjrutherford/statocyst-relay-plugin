namespace Jellyfin.Plugin.StatocystRelay.Account;

/// <summary>Simple in-memory fixed-window limiter per key (remote IP). Bounded: at capacity, unseen keys are refused.</summary>
public sealed class FixedWindowRateLimiter
{
    private const int MaxKeys = 10_000;
    private readonly object _gate = new();
    private readonly Dictionary<string, (long Window, int Count)> _hits = new(StringComparer.Ordinal);
    private readonly int _limit;
    private readonly TimeSpan _window;
    private readonly Func<DateTimeOffset> _now;

    /// <summary>Initializes a new instance of the <see cref="FixedWindowRateLimiter"/> class.</summary>
    /// <param name="limit">Requests per window.</param>
    /// <param name="window">Window length.</param>
    /// <param name="now">Clock (tests).</param>
    public FixedWindowRateLimiter(int limit, TimeSpan window, Func<DateTimeOffset>? now = null)
    {
        _limit = limit;
        _window = window;
        _now = now ?? (() => DateTimeOffset.UtcNow);
    }

    /// <summary>Counts one request.</summary>
    /// <param name="key">Caller key.</param>
    /// <returns>True when allowed.</returns>
    public bool TryAcquire(string key)
    {
        var w = _now().ToUnixTimeMilliseconds() / (long)_window.TotalMilliseconds;
        lock (_gate)
        {
            if (_hits.Count >= MaxKeys / 2)
            {
                foreach (var k in _hits.Where(kv => kv.Value.Window < w).Select(kv => kv.Key).ToList())
                {
                    _hits.Remove(k);
                }
            }

            if (!_hits.TryGetValue(key, out var h) || h.Window != w)
            {
                if (_hits.Count >= MaxKeys)
                {
                    return false;
                }

                h = (w, 0);
            }

            if (h.Count >= _limit)
            {
                return false;
            }

            _hits[key] = (w, h.Count + 1);
            return true;
        }
    }
}
