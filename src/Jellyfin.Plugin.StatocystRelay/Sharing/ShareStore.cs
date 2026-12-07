using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Jellyfin.Plugin.StatocystRelay.Sharing;

/// <summary>Limits and constants of song sharing.</summary>
public static class ShareLimits
{
    /// <summary>Default link lifetime in hours (7 days).</summary>
    public const int DefaultHours = 168;

    /// <summary>Longest link lifetime in hours (30 days).</summary>
    public const int MaxHours = 720;

    /// <summary>Lifetime of the cookie session that replaces a consumed token.</summary>
    public static readonly TimeSpan SessionLifetime = TimeSpan.FromHours(4);

    /// <summary>Links one device may create per <see cref="CreateWindow"/>.</summary>
    public const int CreatesPerWindow = 20;

    /// <summary>Window of the creation rate limit.</summary>
    public static readonly TimeSpan CreateWindow = TimeSpan.FromHours(1);

    /// <summary>Where "Get Statocyst" points for now.</summary>
    public const string GetStatocystUrl = "https://github.com/cjrutherford/statocyst";

    /// <summary>Length of a base64url-encoded 32 byte token.</summary>
    public const int TokenLength = 43;
}

/// <summary>How a share is served.</summary>
public static class ShareModes
{
    /// <summary>Served through the paid relay tunnel under <c>/s/</c>; created by a paired device.</summary>
    public const string Relay = "relay";

    /// <summary>Served on Jellyfin's own public HTTPS address under <c>/StatocystShare/</c>; created with the user's Jellyfin token.</summary>
    public const string Direct = "direct";

    /// <summary>Gets the owner key direct shares carry in <see cref="ShareRecord.DeviceId"/> (so the per-owner rate limit counts them).</summary>
    /// <param name="userId">Jellyfin user id.</param>
    /// <returns>The key.</returns>
    public static string DirectOwner(string userId) => "user:" + userId;
}

/// <summary>One share link. The token itself is never stored, only its SHA-256.</summary>
public sealed class ShareRecord
{
    /// <summary>Gets or sets the public id (32 hex chars), used to list and revoke.</summary>
    public string Id { get; set; } = string.Empty;

    /// <summary>Gets or sets SHA-256 (lower-case hex) of the token's base64url text.</summary>
    public string TokenHash { get; set; } = string.Empty;

    /// <summary>Gets or sets the Jellyfin item id (32 hex chars, no dashes).</summary>
    public string ItemId { get; set; } = string.Empty;

    /// <summary>Gets or sets the creating device.</summary>
    public string DeviceId { get; set; } = string.Empty;

    /// <summary>Gets or sets the Jellyfin user that was allowed to see the item.</summary>
    public string UserId { get; set; } = string.Empty;

    /// <summary>Gets or sets the track title at creation time.</summary>
    public string Title { get; set; } = string.Empty;

    /// <summary>Gets or sets the artist at creation time.</summary>
    public string? Artist { get; set; }

    /// <summary>Gets or sets the creation time.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>Gets or sets the time after which the token can no longer be consumed.</summary>
    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>Gets or sets when the token was consumed by the first play.</summary>
    public DateTimeOffset? ConsumedAt { get; set; }

    /// <summary>Gets or sets how the share is served (<see cref="ShareModes"/>). Records written before direct sharing are relay shares.</summary>
    public string Mode { get; set; } = ShareModes.Relay;

    /// <summary>Gets or sets a value indicating whether the link was revoked.</summary>
    public bool Revoked { get; set; }
}

/// <summary>A cookie session created by consuming a token. Only the hash of the cookie value is kept.</summary>
public sealed class ShareSession
{
    /// <summary>Gets or sets SHA-256 (hex) of the cookie value.</summary>
    public string Hash { get; set; } = string.Empty;

    /// <summary>Gets or sets the share this session is bound to.</summary>
    public string ShareId { get; set; } = string.Empty;

    /// <summary>Gets or sets the session expiry.</summary>
    public DateTimeOffset ExpiresAt { get; set; }
}

/// <summary>Persisted shares and their cookie sessions (shares.json, written atomically like the device registry).</summary>
public sealed class ShareStore
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    private readonly object _gate = new();
    private readonly string? _path;
    private readonly Func<DateTimeOffset> _clock;
    private State _state = new();

    private ShareStore(string? path, Func<DateTimeOffset> clock)
    {
        _path = path;
        _clock = clock;
    }

    /// <summary>Opens the store in <paramref name="dir"/>.</summary>
    /// <param name="dir">Plugin data directory (null = in memory, tests).</param>
    /// <param name="clock">Clock.</param>
    /// <returns>The store.</returns>
    public static ShareStore Open(string? dir, Func<DateTimeOffset>? clock = null)
    {
        if (dir is not null)
        {
            Directory.CreateDirectory(dir);
        }

        var s = new ShareStore(dir is null ? null : Path.Combine(dir, "shares.json"), clock ?? (() => DateTimeOffset.UtcNow));
        if (s._path is not null && File.Exists(s._path))
        {
            try
            {
                s._state = JsonSerializer.Deserialize<State>(File.ReadAllText(s._path)) ?? new State();
            }
            catch (JsonException)
            {
                s._state = new State();
            }
        }

        s.Prune();
        return s;
    }

    /// <summary>Hashes a token (or cookie value) the way the store keeps it.</summary>
    /// <param name="secret">The base64url text.</param>
    /// <returns>Lower-case hex SHA-256.</returns>
    public static string Hash(string secret) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(secret))).ToLowerInvariant();

    /// <summary>Generates 32 random bytes as base64url (43 chars).</summary>
    /// <returns>The text.</returns>
    public static string NewSecret() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Gets whether text looks like a token (43 chars of the base64url alphabet).</summary>
    /// <param name="s">Candidate.</param>
    /// <returns>True when well-formed.</returns>
    public static bool IsWellFormedToken(string s)
    {
        if (s.Length != ShareLimits.TokenLength)
        {
            return false;
        }

        foreach (char c in s)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Creates a share and returns it with the one-time plaintext token.</summary>
    /// <param name="itemId">Jellyfin item id.</param>
    /// <param name="deviceId">Creating device.</param>
    /// <param name="userId">Jellyfin user.</param>
    /// <param name="title">Track title.</param>
    /// <param name="artist">Artist.</param>
    /// <param name="lifetime">Time until the token expires.</param>
    /// <returns>The record and the token.</returns>
    public (ShareRecord Record, string Token) Create(string itemId, string deviceId, string userId, string title, string? artist, TimeSpan lifetime, string mode = ShareModes.Relay)
    {
        var token = NewSecret();
        var now = _clock();
        var rec = new ShareRecord
        {
            Id = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant(),
            TokenHash = Hash(token),
            ItemId = itemId,
            DeviceId = deviceId,
            UserId = userId,
            Title = title,
            Artist = artist,
            CreatedAt = now,
            ExpiresAt = now + lifetime,
            Mode = mode,
        };
        lock (_gate)
        {
            _state.Shares.Add(rec);
            Save();
        }

        return (Clone(rec), token);
    }

    /// <summary>Counts how many shares a device created since a point in time (revoked ones count).</summary>
    /// <param name="deviceId">Device.</param>
    /// <param name="since">Start of the window.</param>
    /// <returns>Count.</returns>
    public int CountCreatedSince(string deviceId, DateTimeOffset since)
    {
        lock (_gate)
        {
            return _state.Shares.Count(s => s.DeviceId == deviceId && s.CreatedAt >= since);
        }
    }

    /// <summary>Looks a share up by its token. Revoked shares are not found.</summary>
    /// <param name="token">Token text.</param>
    /// <returns>The share, or null.</returns>
    public ShareRecord? FindByToken(string token)
    {
        var hash = Hash(token);
        lock (_gate)
        {
            foreach (var s in _state.Shares)
            {
                if (!s.Revoked && FixedEq(s.TokenHash, hash))
                {
                    return Clone(s);
                }
            }
        }

        return null;
    }

    /// <summary>Atomically consumes a token: succeeds for exactly one caller, only while valid and unexpired.</summary>
    /// <param name="token">Token text.</param>
    /// <returns>The share on success, null when unknown, revoked, expired or already consumed.</returns>
    public ShareRecord? TryConsume(string token)
    {
        var hash = Hash(token);
        lock (_gate)
        {
            var now = _clock();
            foreach (var s in _state.Shares)
            {
                if (!FixedEq(s.TokenHash, hash))
                {
                    continue;
                }

                if (s.Revoked || s.ConsumedAt is not null || s.ExpiresAt <= now)
                {
                    return null;
                }

                s.ConsumedAt = now;
                Save();
                return Clone(s);
            }
        }

        return null;
    }

    /// <summary>Starts a cookie session for a (just consumed) share.</summary>
    /// <param name="shareId">Share id.</param>
    /// <returns>The plaintext cookie value.</returns>
    public string StartSession(string shareId)
    {
        var value = NewSecret();
        lock (_gate)
        {
            _state.Sessions.Add(new ShareSession { Hash = Hash(value), ShareId = shareId, ExpiresAt = _clock() + ShareLimits.SessionLifetime });
            Save();
        }

        return value;
    }

    /// <summary>Checks a cookie value against one share: it must be a live session bound to exactly that share, and the share must not be revoked.</summary>
    /// <param name="shareId">The share the request is for.</param>
    /// <param name="cookieValue">Cookie value.</param>
    /// <returns>True when valid.</returns>
    public bool SessionValid(string shareId, string? cookieValue)
    {
        if (string.IsNullOrEmpty(cookieValue) || cookieValue.Length > 64)
        {
            return false;
        }

        var hash = Hash(cookieValue);
        lock (_gate)
        {
            var now = _clock();
            foreach (var s in _state.Sessions)
            {
                if (FixedEq(s.Hash, hash))
                {
                    return s.ShareId == shareId && s.ExpiresAt > now && _state.Shares.Any(x => x.Id == shareId && !x.Revoked);
                }
            }
        }

        return false;
    }

    /// <summary>Gets a share by id (not by token), including revoked ones.</summary>
    /// <param name="id">Share id.</param>
    /// <returns>Copy or null.</returns>
    public ShareRecord? Get(string id)
    {
        lock (_gate)
        {
            var s = _state.Shares.FirstOrDefault(x => x.Id == id);
            return s is null ? null : Clone(s);
        }
    }

    /// <summary>Lists a user's live direct shares.</summary>
    /// <param name="userId">Jellyfin user id.</param>
    /// <returns>Snapshot, newest first.</returns>
    public IReadOnlyList<ShareRecord> ListDirect(string userId) => List(ShareModes.DirectOwner(userId));

    /// <summary>Revokes a direct share owned by a user.</summary>
    /// <param name="id">Share id.</param>
    /// <param name="userId">Owner.</param>
    /// <returns>False when not found or not owned.</returns>
    public bool RevokeDirect(string id, string userId) => Revoke(id, ShareModes.DirectOwner(userId));

    /// <summary>Lists live (not revoked, not pruned) shares, optionally of one device.</summary>
    /// <param name="deviceId">Device filter, or null for all.</param>
    /// <returns>Snapshot, newest first.</returns>
    public IReadOnlyList<ShareRecord> List(string? deviceId)
    {
        lock (_gate)
        {
            return _state.Shares.Where(s => !s.Revoked && (deviceId is null || s.DeviceId == deviceId)).OrderByDescending(s => s.CreatedAt).Select(Clone).ToList();
        }
    }

    /// <summary>Lists live relay shares visible to a sender: owned by the Jellyfin user, or (legacy records without an owner, or when no user is known) created by the device.</summary>
    /// <param name="deviceId">The requesting paired device.</param>
    /// <param name="userId">The requesting Jellyfin user, or null when the request carried no valid token.</param>
    /// <returns>Snapshot, newest first.</returns>
    public IReadOnlyList<ShareRecord> ListOwned(string deviceId, string? userId)
    {
        lock (_gate)
        {
            return _state.Shares.Where(s => !s.Revoked && Owns(s, deviceId, userId)).OrderByDescending(s => s.CreatedAt).Select(Clone).ToList();
        }
    }

    /// <summary>Revokes a share the sender owns (see <see cref="ListOwned"/>).</summary>
    /// <param name="id">Share id.</param>
    /// <param name="deviceId">The requesting paired device.</param>
    /// <param name="userId">The requesting Jellyfin user, or null.</param>
    /// <returns>False when not found or not owned.</returns>
    public bool RevokeOwned(string id, string deviceId, string? userId)
    {
        lock (_gate)
        {
            var s = _state.Shares.FirstOrDefault(x => x.Id == id && !x.Revoked && Owns(x, deviceId, userId));
            if (s is null)
            {
                return false;
            }

            s.Revoked = true;
            _state.Sessions.RemoveAll(x => x.ShareId == id);
            Save();
            return true;
        }
    }

    /// <summary>Records the owner on legacy shares the device created, so they survive a re-pair.</summary>
    /// <param name="deviceId">The device.</param>
    /// <param name="userId">The authenticated Jellyfin user.</param>
    public void BackfillOwner(string deviceId, string userId)
    {
        lock (_gate)
        {
            bool changed = false;
            foreach (var s in _state.Shares.Where(x => x.Mode != ShareModes.Direct && x.UserId.Length == 0 && x.DeviceId == deviceId))
            {
                s.UserId = userId;
                changed = true;
            }

            if (changed)
            {
                Save();
            }
        }
    }

    private static bool Owns(ShareRecord s, string deviceId, string? userId)
    {
        if (s.Mode == ShareModes.Direct)
        {
            return false;
        }

        if (userId is not null && s.UserId == userId)
        {
            return true;
        }

        return s.DeviceId == deviceId && (userId is null || s.UserId.Length == 0);
    }

    /// <summary>Revokes a share and ends its sessions.</summary>
    /// <param name="id">Share id.</param>
    /// <param name="deviceId">Only revoke when created by this device (null: admin, any).</param>
    /// <returns>False when not found (or not owned).</returns>
    public bool Revoke(string id, string? deviceId)
    {
        lock (_gate)
        {
            var s = _state.Shares.FirstOrDefault(x => x.Id == id && !x.Revoked && (deviceId is null || x.DeviceId == deviceId));
            if (s is null)
            {
                return false;
            }

            s.Revoked = true;
            _state.Sessions.RemoveAll(x => x.ShareId == id);
            Save();
            return true;
        }
    }

    /// <summary>Removes expired records: shares past their expiry once their session (if any) is over, and dead sessions.</summary>
    /// <returns>How many shares were removed.</returns>
    public int Prune()
    {
        lock (_gate)
        {
            var now = _clock();
            _state.Sessions.RemoveAll(x => x.ExpiresAt <= now);
            var live = _state.Sessions.Select(x => x.ShareId).ToHashSet();
            int n = _state.Shares.RemoveAll(s => !live.Contains(s.Id) && (s.ExpiresAt <= now || s.ConsumedAt is not null) && (s.ConsumedAt ?? s.ExpiresAt) + TimeSpan.FromDays(1) <= now);
            if (n > 0)
            {
                Save();
            }

            return n;
        }
    }

    private static bool FixedEq(string a, string b) => a.Length == b.Length && CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(a), Encoding.ASCII.GetBytes(b));

    private static ShareRecord Clone(ShareRecord s) => new()
    {
        Id = s.Id,
        TokenHash = s.TokenHash,
        ItemId = s.ItemId,
        DeviceId = s.DeviceId,
        UserId = s.UserId,
        Title = s.Title,
        Artist = s.Artist,
        CreatedAt = s.CreatedAt,
        ExpiresAt = s.ExpiresAt,
        ConsumedAt = s.ConsumedAt,
        Revoked = s.Revoked,
        Mode = s.Mode,
    };

    private void Save()
    {
        if (_path is null)
        {
            return;
        }

        var tmp = _path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_state, Json));
        File.Move(tmp, _path, overwrite: true);
    }

    private sealed class State
    {
        public List<ShareRecord> Shares { get; set; } = new();

        public List<ShareSession> Sessions { get; set; } = new();
    }
}

/// <summary>Sliding-window counter per key (in memory).</summary>
public sealed class RateLimiter
{
    private readonly object _gate = new();
    private readonly Dictionary<string, Queue<DateTimeOffset>> _hits = new();
    private readonly int _max;
    private readonly TimeSpan _window;
    private readonly Func<DateTimeOffset> _clock;

    /// <summary>Initializes a new instance of the <see cref="RateLimiter"/> class.</summary>
    /// <param name="max">Hits allowed per window.</param>
    /// <param name="window">Window length.</param>
    /// <param name="clock">Clock.</param>
    public RateLimiter(int max, TimeSpan window, Func<DateTimeOffset>? clock = null)
    {
        _max = max;
        _window = window;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    /// <summary>Gets whether the key has already used up its allowance (without recording anything).</summary>
    /// <param name="key">Who.</param>
    /// <returns>True when limited.</returns>
    public bool IsLimited(string key)
    {
        lock (_gate)
        {
            var now = _clock();
            if (!_hits.TryGetValue(key, out var q))
            {
                return false;
            }

            while (q.Count > 0 && now - q.Peek() > _window)
            {
                q.Dequeue();
            }

            return q.Count >= _max;
        }
    }

    /// <summary>Records a hit and says whether it is within the limit.</summary>
    /// <param name="key">Who.</param>
    /// <returns>True when allowed.</returns>
    public bool TryHit(string key)
    {
        lock (_gate)
        {
            var now = _clock();
            if (!_hits.TryGetValue(key, out var q))
            {
                if (_hits.Count > 10000)
                {
                    foreach (var k in _hits.Where(kv => kv.Value.Count == 0 || now - kv.Value.Peek() > _window).Select(kv => kv.Key).ToList())
                    {
                        _hits.Remove(k);
                    }
                }

                _hits[key] = q = new Queue<DateTimeOffset>();
            }

            while (q.Count > 0 && now - q.Peek() > _window)
            {
                q.Dequeue();
            }

            if (q.Count >= _max)
            {
                return false;
            }

            q.Enqueue(now);
            return true;
        }
    }
}
