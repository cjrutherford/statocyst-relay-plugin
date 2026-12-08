using System.Security.Claims;
using System.Text.Json.Serialization;
using MediaBrowser.Controller.Net;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Jellyfin.Plugin.StatocystRelay.Account;

/// <summary>Request body of Link and SignIn.</summary>
/// <param name="Assertion">The OT jellyfin assertion.</param>
public sealed record AccountAssertionRequest([property: JsonPropertyName("assertion")] string? Assertion);

/// <summary>Sign in to Jellyfin with a Statocyst account (OT jellyfin assertion).</summary>
[ApiController]
[Route("StatocystRelay/Account")]
public sealed class AccountController : ControllerBase
{
    private readonly AccountService _svc;
    private readonly IAuthorizationContext _auth;

    /// <summary>Initializes a new instance of the <see cref="AccountController"/> class.</summary>
    /// <param name="svc">Account logic.</param>
    /// <param name="auth">Jellyfin authorization context (parses the client header).</param>
    public AccountController(AccountService svc, IAuthorizationContext auth)
    {
        _svc = svc;
        _auth = auth;
    }

    /// <summary>Tells the app whether this server offers Statocyst sign-in.</summary>
    /// <returns><c>{enabled}</c>.</returns>
    [HttpGet("Status")]
    [AllowAnonymous]
    public IActionResult Status() => Ok(new { enabled = _svc.Enabled });

    /// <summary>Links the assertion's account to the calling user.</summary>
    /// <param name="body">The assertion.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns><c>{linked:true}</c>, or an error.</returns>
    [HttpPost("Link")]
    [Authorize]
    public async Task<IActionResult> Link([FromBody] AccountAssertionRequest body, CancellationToken ct)
    {
        if (!Guid.TryParse(User.FindFirstValue("Jellyfin-UserId"), out var userId))
        {
            return Unauthorized();
        }

        return Result(await _svc.LinkAsync(userId, body?.Assertion, DateTimeOffset.UtcNow, ct).ConfigureAwait(false));
    }

    /// <summary>Signs in the linked user without a password.</summary>
    /// <param name="body">The assertion.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>The <c>AuthenticationResult</c>, or an error.</returns>
    [HttpPost("SignIn")]
    [AllowAnonymous]
    public async Task<IActionResult> SignIn([FromBody] AccountAssertionRequest body, CancellationToken ct)
    {
        AccountClient? client = null;
        try
        {
            var a = await _auth.GetAuthorizationInfo(Request).ConfigureAwait(false);
            client = new AccountClient(a.Client ?? string.Empty, a.Device ?? string.Empty, a.DeviceId ?? string.Empty, a.Version ?? string.Empty);
        }
        catch (Exception)
        {
            // no usable client header: the service answers 400
        }

        return Result(await _svc.SignInAsync(body?.Assertion, client, HttpContext.Connection.RemoteIpAddress?.ToString(), ct).ConfigureAwait(false));
    }

    /// <summary>Lists linked accounts (admin).</summary>
    /// <returns>Rows.</returns>
    [HttpGet("Links")]
    [Authorize(Policy = "RequiresElevation")]
    public IActionResult Links() => Ok(_svc.List());

    /// <summary>Unlinks an account and ends the sessions sign-in created for it (admin).</summary>
    /// <param name="id">Row id.</param>
    /// <returns>204, or 404.</returns>
    [HttpDelete("Links/{id}")]
    [Authorize(Policy = "RequiresElevation")]
    public async Task<IActionResult> Unlink(string id) => await _svc.UnlinkAsync(id).ConfigureAwait(false) ? NoContent() : NotFound();

    /// <summary>Gets the admin settings.</summary>
    /// <returns>The settings.</returns>
    [HttpGet("Settings")]
    [Authorize(Policy = "RequiresElevation")]
    public IActionResult GetSettings() => Ok(new { enabled = PluginAccountSettings.Get().Enabled, allowAdmins = PluginAccountSettings.Get().AllowAdmins });

    /// <summary>Saves the admin settings.</summary>
    /// <param name="body">The settings.</param>
    /// <returns>204.</returns>
    [HttpPost("Settings")]
    [Authorize(Policy = "RequiresElevation")]
    public IActionResult SetSettings([FromBody] AccountSettingsRequest body)
    {
        var plugin = Plugin.Instance;
        if (plugin is null)
        {
            return StatusCode(503);
        }

        var c = plugin.Configuration;
        c.AllowAccountSignIn = body.Enabled;
        c.AllowAccountSignInForAdmins = body.AllowAdmins;
        plugin.UpdateConfiguration(c);
        return NoContent();
    }

    private IActionResult Result(AccountOutcome o) => o.Body is null ? StatusCode(o.Status) : new ObjectResult(o.Body) { StatusCode = o.Status };
}

/// <summary>Admin settings body.</summary>
/// <param name="Enabled">Feature switch.</param>
/// <param name="AllowAdmins">Allow administrator accounts.</param>
public sealed record AccountSettingsRequest(bool Enabled, bool AllowAdmins);

/// <summary>Reads the account settings from the plugin configuration.</summary>
public static class PluginAccountSettings
{
    /// <summary>Gets the current settings.</summary>
    /// <returns>The settings.</returns>
    public static AccountSettings Get()
    {
        var c = Plugin.Instance?.Configuration;
        return new AccountSettings(c?.AllowAccountSignIn ?? true, c?.AllowAccountSignInForAdmins ?? false);
    }
}
