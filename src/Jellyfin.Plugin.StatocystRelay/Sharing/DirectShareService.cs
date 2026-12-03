using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.StatocystRelay.Sharing;

/// <summary>What the direct-share sender API needs to know about the HTTP request, as Jellyfin resolved it.</summary>
/// <param name="Token">The caller's Jellyfin token (Authorization header), or null.</param>
/// <param name="Scheme">Request scheme after Jellyfin's own forwarded-proto handling.</param>
/// <param name="HostPort">Request Host (with port when not default).</param>
/// <param name="PathBase">Jellyfin base path.</param>
internal sealed record DirectRequest(string? Token, string Scheme, string HostPort, string PathBase);

/// <summary>A status code and a JSON body (null body: no content).</summary>
/// <param name="Status">HTTP status.</param>
/// <param name="Body">Value to serialize.</param>
internal sealed record DirectReply(int Status, object? Body);

/// <summary>
/// The sender side of direct sharing: create, list and revoke single-use links with the Jellyfin user's own token, no device certificate.
/// The owner of a share is the Jellyfin user; the rate limit is <see cref="ShareLimits.CreatesPerWindow"/> per user per hour.
/// </summary>
internal sealed class DirectShareService
{
    private readonly ShareStore _store;
    private readonly IShareAuthorizer _auth;
    private readonly Func<bool> _allowed;
    private readonly Func<string?> _configuredUrl;
    private readonly Func<string?> _publishedUrl;
    private readonly ILogger _log;
    private readonly Func<DateTimeOffset> _clock;

    public DirectShareService(ShareStore store, IShareAuthorizer auth, Func<bool> allowed, Func<string?> configuredUrl, Func<string?> publishedUrl, ILogger log, Func<DateTimeOffset>? clock = null)
    {
        _store = store;
        _auth = auth;
        _allowed = allowed;
        _configuredUrl = configuredUrl;
        _publishedUrl = publishedUrl;
        _log = log;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    /// <summary>Gets the link base URL for a request (and the reason when there is none).</summary>
    /// <param name="r">The request.</param>
    /// <returns>The base URL, or null with a reason.</returns>
    public (string? Url, string? Reason) BaseUrl(DirectRequest r) => PublicHost.ResolveBase(_configuredUrl(), _publishedUrl(), r.Scheme, r.HostPort, r.PathBase);

    /// <summary>GET DirectShares/Info: whether this server can share directly, and the base URL links would use.</summary>
    /// <param name="r">The request.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>The reply.</returns>
    public async Task<DirectReply> InfoAsync(DirectRequest r, CancellationToken ct)
    {
        var (user, fail) = await UserAsync(r, ct).ConfigureAwait(false);
        if (user is null)
        {
            return fail!;
        }

        if (!_allowed())
        {
            return new(200, new { enabled = false, baseUrl = (string?)null, reason = "sharing_disabled" });
        }

        var (url, reason) = BaseUrl(r);
        return new(200, new { enabled = url is not null, baseUrl = url, reason });
    }

    /// <summary>POST DirectShares.</summary>
    /// <param name="r">The request.</param>
    /// <param name="itemRaw">Body itemId.</param>
    /// <param name="hours">Body expiresInHours (null: default).</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>The reply.</returns>
    public async Task<DirectReply> CreateAsync(DirectRequest r, string? itemRaw, int? hours, CancellationToken ct)
    {
        var (user, fail) = await UserAsync(r, ct).ConfigureAwait(false);
        if (user is null)
        {
            return fail!;
        }

        if (!_allowed())
        {
            return new(403, new { error = "sharing_disabled", message = "Song sharing is turned off on this server." });
        }

        var h = hours ?? ShareLimits.DefaultHours;
        if (itemRaw is null || !Guid.TryParse(itemRaw, out var guid) || h < 1 || h > ShareLimits.MaxHours)
        {
            return new(400, new { error = "bad_request", message = $"Body: {{\"itemId\":\"<audio item id>\",\"expiresInHours\":1..{ShareLimits.MaxHours}}}." });
        }

        var (baseUrl, _) = BaseUrl(r);
        if (baseUrl is null)
        {
            return new(409, new { error = "no_public_url", message = "This server has no public HTTPS address. Set one in the Statocyst plugin settings." });
        }

        var owner = ShareModes.DirectOwner(user);
        var now = _clock();
        if (_store.CountCreatedSince(owner, now - ShareLimits.CreateWindow) >= ShareLimits.CreatesPerWindow)
        {
            return new(429, new { error = "rate_limited", message = "Too many share links from this user. Try again later." });
        }

        var itemId = guid.ToString("N");
        ShareAuthResult? who;
        try
        {
            who = await _auth.AuthorizeAsync(r.Token!, itemId, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException)
        {
            _log.LogWarning("direct share authorization failed: {Msg}", ex.Message);
            return new(502, new { error = "jellyfin_unavailable" });
        }

        if (who is null || who.UserId != user)
        {
            return new(403, new { error = "forbidden", message = "This user cannot share that track." });
        }

        var (rec, secret) = _store.Create(itemId, owner, who.UserId, who.Title, who.Artist, TimeSpan.FromHours(h), ShareModes.Direct);
        _log.LogInformation("direct share {Id} created by user {User}", rec.Id, user);
        return new(201, new { id = rec.Id, url = $"{baseUrl}{DirectRoute.Prefix}/{secret}", expiresAt = rec.ExpiresAt });
    }

    /// <summary>GET DirectShares: the caller's shares.</summary>
    /// <param name="r">The request.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>The reply.</returns>
    public async Task<DirectReply> ListAsync(DirectRequest r, CancellationToken ct)
    {
        var (user, fail) = await UserAsync(r, ct).ConfigureAwait(false);
        if (user is null)
        {
            return fail!;
        }

        if (!_allowed())
        {
            return new(403, new { error = "sharing_disabled", message = "Song sharing is turned off on this server." });
        }

        var now = _clock();
        return new(200, _store.ListDirect(user).Select(s => new
        {
            id = s.Id,
            itemId = s.ItemId,
            title = s.Title,
            artist = s.Artist,
            createdAt = s.CreatedAt,
            expiresAt = s.ExpiresAt,
            consumedAt = s.ConsumedAt,
            status = s.ConsumedAt is not null ? "played" : s.ExpiresAt <= now ? "expired" : "active",
            mode = ShareModes.Direct,
        }).ToList());
    }

    /// <summary>DELETE DirectShares/{id}.</summary>
    /// <param name="r">The request.</param>
    /// <param name="id">Share id.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>The reply.</returns>
    public async Task<DirectReply> DeleteAsync(DirectRequest r, string id, CancellationToken ct)
    {
        var (user, fail) = await UserAsync(r, ct).ConfigureAwait(false);
        if (user is null)
        {
            return fail!;
        }

        return _store.RevokeDirect(id.ToLowerInvariant(), user) ? new(204, null) : new(404, new { error = "not_found" });
    }

    private async Task<(string? User, DirectReply? Fail)> UserAsync(DirectRequest r, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(r.Token))
        {
            return (null, new(401, new { error = "missing_token", message = "Send the Jellyfin token in the Authorization header." }));
        }

        try
        {
            var user = await _auth.GetUserIdAsync(r.Token, ct).ConfigureAwait(false);
            return user is null ? (null, new(401, new { error = "invalid_token" })) : (user, null);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException)
        {
            _log.LogWarning("direct share token check failed: {Msg}", ex.Message);
            return (null, new(502, new { error = "jellyfin_unavailable" }));
        }
    }
}

/// <summary>Route constants of direct mode.</summary>
internal static class DirectRoute
{
    /// <summary>Recipient route prefix; cannot collide with Jellyfin's web client paths.</summary>
    public const string Prefix = "/StatocystShare";
}
