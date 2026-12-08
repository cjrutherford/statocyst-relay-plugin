using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.Session;

namespace Jellyfin.Plugin.StatocystRelay.Account;

/// <summary>User lookups through <see cref="IUserManager"/>.</summary>
public sealed class JellyfinAccountUsers : IAccountUsers
{
    private readonly IUserManager _users;

    /// <summary>Initializes a new instance of the <see cref="JellyfinAccountUsers"/> class.</summary>
    /// <param name="users">Jellyfin user manager.</param>
    public JellyfinAccountUsers(IUserManager users) => _users = users;

    /// <inheritdoc />
    public AccountUser? Find(Guid id)
    {
        var u = _users.GetUserById(id);
        if (u is null)
        {
            return null;
        }

        var dto = _users.GetUserDto(u);
        return new AccountUser(id, dto.Name ?? string.Empty, dto.Policy?.IsAdministrator ?? false, dto.Policy?.IsDisabled ?? false);
    }
}

/// <summary>
/// Session creation through <see cref="ISessionManager.AuthenticateDirect"/>, the supported password-less entry point that Jellyfin's own
/// Quick Connect sign-in uses; it creates the device, the access token and the <c>AuthenticationResult</c> exactly like a normal login.
/// </summary>
public sealed class JellyfinAccountSessions : IAccountSessions
{
    private readonly ISessionManager _sessions;

    /// <summary>Initializes a new instance of the <see cref="JellyfinAccountSessions"/> class.</summary>
    /// <param name="sessions">Jellyfin session manager.</param>
    public JellyfinAccountSessions(ISessionManager sessions) => _sessions = sessions;

    /// <inheritdoc />
    public async Task<AccountSession> CreateAsync(AccountUser user, AccountClient client, string? remoteIp)
    {
        var result = await _sessions.AuthenticateDirect(new AuthenticationRequest
        {
            UserId = user.Id,
            Username = user.Name,
            App = client.Client,
            AppVersion = client.Version,
            DeviceId = client.DeviceId,
            DeviceName = client.Device,
            RemoteEndPoint = remoteIp,
        }).ConfigureAwait(false);
        return new AccountSession(result, result.AccessToken);
    }

    /// <inheritdoc />
    public Task RevokeAsync(string accessToken) => _sessions.Logout(accessToken);
}
