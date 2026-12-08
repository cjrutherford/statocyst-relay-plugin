using System.Text.Json;

namespace Jellyfin.Plugin.StatocystRelay.Account;

/// <summary>A Statocyst account (OT <c>sub</c>) linked to one Jellyfin user.</summary>
public sealed class AccountLink
{
    /// <summary>Gets or sets the OT user id.</summary>
    public string Sub { get; set; } = string.Empty;

    /// <summary>Gets or sets the Jellyfin user id.</summary>
    public Guid UserId { get; set; }

    /// <summary>Gets or sets when the link was made.</summary>
    public DateTimeOffset LinkedAt { get; set; }

    /// <summary>Gets or sets the access tokens the sign-in endpoint created for this link (revoked on unlink).</summary>
    public List<string> Tokens { get; set; } = new();
}

/// <summary>Persisted links (account-links.json, 0600, written atomically). One sub maps to one Jellyfin user.</summary>
public sealed class AccountLinkStore
{
    private const int MaxTokensPerLink = 64;
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    private readonly object _gate = new();
    private readonly string? _path;
    private List<AccountLink> _links = new();

    private AccountLinkStore(string? path) => _path = path;

    /// <summary>Opens the store in <paramref name="dir"/>.</summary>
    /// <param name="dir">Plugin data directory (null = in memory, tests).</param>
    /// <returns>The store.</returns>
    public static AccountLinkStore Open(string? dir)
    {
        if (dir is not null)
        {
            Directory.CreateDirectory(dir);
        }

        var s = new AccountLinkStore(dir is null ? null : Path.Combine(dir, "account-links.json"));
        if (s._path is not null && File.Exists(s._path))
        {
            try
            {
                s._links = JsonSerializer.Deserialize<List<AccountLink>>(File.ReadAllText(s._path)) ?? new();
            }
            catch (JsonException)
            {
                s._links = new();
            }
        }

        return s;
    }

    /// <summary>Links <paramref name="sub"/> to <paramref name="userId"/>, replacing any earlier link of that sub.</summary>
    /// <param name="sub">OT user id.</param>
    /// <param name="userId">Jellyfin user id.</param>
    /// <param name="now">Link time.</param>
    /// <returns>Tokens of the replaced link that must be revoked (empty when none, or when the same user was relinked).</returns>
    public IReadOnlyList<string> Link(string sub, Guid userId, DateTimeOffset now)
    {
        lock (_gate)
        {
            var old = _links.Find(l => l.Sub == sub);
            var revoke = old is not null && old.UserId != userId ? old.Tokens.ToList() : new List<string>();
            var keep = old is not null && old.UserId == userId ? old.Tokens : new List<string>();
            _links.RemoveAll(l => l.Sub == sub);
            _links.Add(new AccountLink { Sub = sub, UserId = userId, LinkedAt = now, Tokens = keep });
            Save();
            return revoke;
        }
    }

    /// <summary>Gets a copy of the link for <paramref name="sub"/>.</summary>
    /// <param name="sub">OT user id.</param>
    /// <returns>The link, or null.</returns>
    public AccountLink? Get(string sub)
    {
        lock (_gate)
        {
            return _links.Find(l => l.Sub == sub) is { } l ? Copy(l) : null;
        }
    }

    /// <summary>Lists all links.</summary>
    /// <returns>Copies, oldest first.</returns>
    public IReadOnlyList<AccountLink> List()
    {
        lock (_gate)
        {
            return _links.OrderBy(l => l.LinkedAt).Select(Copy).ToList();
        }
    }

    /// <summary>Removes a link.</summary>
    /// <param name="sub">OT user id.</param>
    /// <returns>The removed link (with the tokens to revoke), or null.</returns>
    public AccountLink? Remove(string sub)
    {
        lock (_gate)
        {
            var l = _links.Find(x => x.Sub == sub);
            if (l is null)
            {
                return null;
            }

            _links.Remove(l);
            Save();
            return l;
        }
    }

    /// <summary>Records an access token created for a link.</summary>
    /// <param name="sub">OT user id.</param>
    /// <param name="token">Jellyfin access token.</param>
    public void AddToken(string sub, string token)
    {
        lock (_gate)
        {
            var l = _links.Find(x => x.Sub == sub);
            if (l is null)
            {
                return;
            }

            l.Tokens.Add(token);
            if (l.Tokens.Count > MaxTokensPerLink)
            {
                l.Tokens.RemoveRange(0, l.Tokens.Count - MaxTokensPerLink);
            }

            Save();
        }
    }

    private static AccountLink Copy(AccountLink l) => new() { Sub = l.Sub, UserId = l.UserId, LinkedAt = l.LinkedAt, Tokens = l.Tokens.ToList() };

    private void Save()
    {
        if (_path is null)
        {
            return;
        }

        var tmp = _path + ".tmp";
        File.Delete(tmp);
        SecretFile.CreateNew(tmp, JsonSerializer.Serialize(_links, Json));
        File.Move(tmp, _path, overwrite: true);
    }
}
