using Jellyfin.Plugin.StatocystRelay.Ot;

namespace Jellyfin.Plugin.StatocystRelay.Account;

/// <summary>A Jellyfin user as far as account sign-in cares.</summary>
/// <param name="Id">User id.</param>
/// <param name="Name">User name.</param>
/// <param name="IsAdmin">Administrator.</param>
/// <param name="IsDisabled">Disabled.</param>
public sealed record AccountUser(Guid Id, string Name, bool IsAdmin, bool IsDisabled);

/// <summary>Client details from the Jellyfin Authorization header.</summary>
/// <param name="Client">Client (app) name.</param>
/// <param name="Device">Device name.</param>
/// <param name="DeviceId">Device id.</param>
/// <param name="Version">Client version.</param>
public sealed record AccountClient(string Client, string Device, string DeviceId, string Version);

/// <summary>A session the gateway created.</summary>
/// <param name="Body">The <c>AuthenticationResult</c> to return as JSON.</param>
/// <param name="AccessToken">Its access token (kept only to revoke it).</param>
public sealed record AccountSession(object Body, string AccessToken);

/// <summary>Jellyfin user lookups.</summary>
public interface IAccountUsers
{
    /// <summary>Finds a user.</summary>
    /// <param name="id">User id.</param>
    /// <returns>The user, or null.</returns>
    AccountUser? Find(Guid id);
}

/// <summary>Jellyfin session creation and revocation.</summary>
public interface IAccountSessions
{
    /// <summary>Creates a session for a user without a password.</summary>
    /// <param name="user">User.</param>
    /// <param name="client">Client details.</param>
    /// <param name="remoteIp">Caller address.</param>
    /// <returns>The session.</returns>
    Task<AccountSession> CreateAsync(AccountUser user, AccountClient client, string? remoteIp);

    /// <summary>Revokes an access token (no error when it is already gone).</summary>
    /// <param name="accessToken">Token.</param>
    /// <returns>A task.</returns>
    Task RevokeAsync(string accessToken);
}

/// <summary>Admin settings for Statocyst sign-in.</summary>
/// <param name="Enabled">Feature switch.</param>
/// <param name="AllowAdmins">Whether administrator accounts may link and sign in.</param>
public sealed record AccountSettings(bool Enabled, bool AllowAdmins);

/// <summary>Result of an account operation: an HTTP status and a JSON body.</summary>
/// <param name="Status">HTTP status.</param>
/// <param name="Body">Body (null for none).</param>
public sealed record AccountOutcome(int Status, object? Body);

/// <summary>Link, sign-in, list and unlink logic, free of ASP.NET types so it can be tested.</summary>
public sealed class AccountService
{
    private readonly JellyfinAssertionVerifier _verifier;
    private readonly AccountLinkStore _store;
    private readonly IAccountUsers _users;
    private readonly IAccountSessions _sessions;
    private readonly Func<AccountSettings> _settings;
    private readonly FixedWindowRateLimiter _limiter;

    /// <summary>Initializes a new instance of the <see cref="AccountService"/> class.</summary>
    /// <param name="verifier">Assertion verifier.</param>
    /// <param name="store">Link store.</param>
    /// <param name="users">User lookups.</param>
    /// <param name="sessions">Session gateway.</param>
    /// <param name="settings">Current settings.</param>
    /// <param name="limiter">Sign-in rate limiter (per remote IP).</param>
    public AccountService(JellyfinAssertionVerifier verifier, AccountLinkStore store, IAccountUsers users, IAccountSessions sessions, Func<AccountSettings> settings, FixedWindowRateLimiter limiter)
    {
        _verifier = verifier;
        _store = store;
        _users = users;
        _sessions = sessions;
        _settings = settings;
        _limiter = limiter;
    }

    /// <summary>Gets a value indicating whether Statocyst sign-in is switched on.</summary>
    public bool Enabled => _settings().Enabled;

    /// <summary>Links the assertion's account to the calling Jellyfin user.</summary>
    /// <param name="userId">The authenticated Jellyfin user.</param>
    /// <param name="assertion">The OT assertion.</param>
    /// <param name="now">Link time.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>The outcome.</returns>
    public async Task<AccountOutcome> LinkAsync(Guid userId, string? assertion, DateTimeOffset now, CancellationToken ct)
    {
        var s = _settings();
        if (!s.Enabled)
        {
            return new(404, null);
        }

        var sub = await VerifyAsync(assertion, ct).ConfigureAwait(false);
        if (sub.Failure is not null)
        {
            return sub.Failure;
        }

        var user = _users.Find(userId);
        if (user is null || user.IsDisabled)
        {
            return new(401, new { error = "unauthorized" });
        }

        if (user.IsAdmin && !s.AllowAdmins)
        {
            return new(403, new { error = "admin_not_allowed" });
        }

        foreach (var t in _store.Link(sub.Sub!, userId, now))
        {
            await RevokeQuietly(t).ConfigureAwait(false);
        }

        return new(200, new { linked = true });
    }

    /// <summary>Signs the linked user in without a password.</summary>
    /// <param name="assertion">The OT assertion.</param>
    /// <param name="client">Client details, or null when the header was missing.</param>
    /// <param name="remoteIp">Caller address.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>The outcome; on 200 the body is the <c>AuthenticationResult</c>.</returns>
    public async Task<AccountOutcome> SignInAsync(string? assertion, AccountClient? client, string? remoteIp, CancellationToken ct)
    {
        var s = _settings();
        if (!s.Enabled)
        {
            return new(404, null);
        }

        if (!_limiter.TryAcquire(remoteIp ?? "unknown"))
        {
            return new(429, new { error = "rate_limited" });
        }

        var sub = await VerifyAsync(assertion, ct).ConfigureAwait(false);
        if (sub.Failure is not null)
        {
            return sub.Failure;
        }

        var link = _store.Get(sub.Sub!);
        if (link is null)
        {
            return new(404, new { error = "not_linked" });
        }

        var user = _users.Find(link.UserId);
        if (user is null || user.IsDisabled || (user.IsAdmin && !s.AllowAdmins))
        {
            return new(403, new { error = "forbidden" });
        }

        if (client is null || string.IsNullOrWhiteSpace(client.DeviceId))
        {
            return new(400, new { error = "missing_client_info" });
        }

        var session = await _sessions.CreateAsync(user, client, remoteIp).ConfigureAwait(false);
        _store.AddToken(sub.Sub!, session.AccessToken);
        return new(200, session.Body);
    }

    /// <summary>Lists linked accounts for the admin page.</summary>
    /// <returns>Rows with the Jellyfin user name and link date (never the OT id).</returns>
    public IReadOnlyList<object> List() => _store.List().Select(l => (object)new
    {
        id = LinkId(l.Sub),
        userId = l.UserId,
        userName = _users.Find(l.UserId)?.Name ?? "(deleted user)",
        linkedAt = l.LinkedAt,
    }).ToList();

    /// <summary>Removes a link by its list id and revokes the sessions it created.</summary>
    /// <param name="id">Row id from <see cref="List"/>.</param>
    /// <returns>True when a link was removed.</returns>
    public async Task<bool> UnlinkAsync(string id)
    {
        var l = _store.List().FirstOrDefault(x => LinkId(x.Sub) == id);
        if (l is null || _store.Remove(l.Sub) is not { } removed)
        {
            return false;
        }

        foreach (var t in removed.Tokens)
        {
            await RevokeQuietly(t).ConfigureAwait(false);
        }

        return true;
    }

    private static string LinkId(string sub) => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(sub)))[..16].ToLowerInvariant();

    private async Task<(string? Sub, AccountOutcome? Failure)> VerifyAsync(string? assertion, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(assertion))
        {
            return (null, new(400, new { error = "invalid_assertion" }));
        }

        try
        {
            return (await _verifier.VerifyAsync(assertion, ct).ConfigureAwait(false), null);
        }
        catch (OtJwtException)
        {
            return (null, new(401, new { error = "invalid_assertion" }));
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or InvalidOperationException)
        {
            return (null, new(503, new { error = "unavailable" }));
        }
    }

    private async Task RevokeQuietly(string token)
    {
        try
        {
            await _sessions.RevokeAsync(token).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // already gone, or the session store is unavailable; the link is removed regardless
        }
    }
}
