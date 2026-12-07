using Jellyfin.Plugin.StatocystRelay.Configuration;
using Jellyfin.Plugin.StatocystRelay.Connector;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Jellyfin.Plugin.StatocystRelay.Ot;

/// <summary>Plugin configuration backed implementation of <see cref="IOtConfig"/>.</summary>
public sealed class PluginOtConfig : IOtConfig
{
    private static PluginConfiguration Cfg => Plugin.Instance?.Configuration ?? new PluginConfiguration();

    /// <inheritdoc />
    public OtEndpoints Endpoints => OtEndpoints.From(Cfg.OtOauthBase, Cfg.OtIssuerUrl, Cfg.OtJwksUrlOverride);

    /// <inheritdoc />
    public OtAccount? Account => string.IsNullOrEmpty(Cfg.OtSub) ? null : new OtAccount(Cfg.OtSub, Cfg.OtIssuer, Cfg.OtJwksUrl, Cfg.OtEmail);

    /// <inheritdoc />
    public string ClientName
    {
        get
        {
            var n = new string(Environment.MachineName.Where(c => !char.IsControl(c)).ToArray()).Trim();
            return "Jellyfin server" + (n.Length == 0 ? string.Empty : " " + (n.Length > 48 ? n[..48] : n));
        }
    }

    /// <inheritdoc />
    public void SetAccount(OtAccount? a)
    {
        var plugin = Plugin.Instance ?? throw new InvalidOperationException("plugin not loaded");
        var c = plugin.Configuration;
        c.OtSub = a?.Sub ?? string.Empty;
        c.OtIssuer = a?.Issuer ?? string.Empty;
        c.OtJwksUrl = a?.JwksUrl ?? string.Empty;
        c.OtEmail = a?.Email ?? string.Empty;
        plugin.UpdateConfiguration(c);
    }
}

/// <summary>Request body for the OT address settings.</summary>
/// <param name="OauthBase">OAuth base URL (empty: default).</param>
/// <param name="Issuer">Issuer (empty: default).</param>
/// <param name="JwksUrl">JWKS URL (empty: derived).</param>
public sealed record OtSettingsRequest(string? OauthBase, string? Issuer, string? JwksUrl);

/// <summary>Admin-only endpoints behind the "Sign in with statocyst.app" button. The device code never leaves the server.</summary>
[ApiController]
[Route("StatocystRelay/SignIn")]
public sealed class OtSignInController : ControllerBase
{
    private readonly OtSignIn _signIn;

    /// <summary>Initializes a new instance of the <see cref="OtSignInController"/> class.</summary>
    /// <param name="signIn">The sign-in service.</param>
    public OtSignInController(OtSignIn signIn) => _signIn = signIn;

    /// <summary>Starts a device authorization.</summary>
    /// <param name="ct">Cancellation.</param>
    /// <returns>The user code and the address to open.</returns>
    [HttpPost("Start")]
    [Authorize(Policy = "RequiresElevation")]
    public async Task<IActionResult> Start(CancellationToken ct)
    {
        try
        {
            var s = await _signIn.StartAsync(ct).ConfigureAwait(false);
            return Ok(new { userCode = s.UserCode, verificationUri = s.VerificationUri, verificationUriComplete = s.VerificationUriComplete, interval = s.Interval, expiresIn = s.ExpiresIn });
        }
        catch (OtSignInException e)
        {
            return StatusCode(502, new { error = e.Code });
        }
    }

    /// <summary>Polls the sign-in.</summary>
    /// <param name="ct">Cancellation.</param>
    /// <returns>status (pending, denied, expired, linked, error, none), the interval and the email once linked.</returns>
    [HttpPost("Poll")]
    [Authorize(Policy = "RequiresElevation")]
    public async Task<IActionResult> Poll(CancellationToken ct)
    {
        var p = await _signIn.PollAsync(ct).ConfigureAwait(false);
        return Ok(new { status = p.Status, interval = p.Interval, email = p.Email, error = p.Error });
    }

    /// <summary>Gets the linked account and any pending code.</summary>
    /// <returns>The state.</returns>
    [HttpGet("Status")]
    [Authorize(Policy = "RequiresElevation")]
    public IActionResult Status()
    {
        var s = _signIn.Status();
        return Ok(new
        {
            linked = s.Linked,
            email = s.Email,
            pending = s.Pending is null ? null : new { userCode = s.Pending.UserCode, verificationUri = s.Pending.VerificationUri, verificationUriComplete = s.Pending.VerificationUriComplete, interval = s.Pending.Interval },
        });
    }

    /// <summary>Forgets the linked account (local only).</summary>
    /// <returns>204.</returns>
    [HttpPost("SignOut")]
    [Authorize(Policy = "RequiresElevation")]
    public IActionResult Unlink()
    {
        _signIn.SignOut();
        return NoContent();
    }

    /// <summary>Saves the OT addresses after validating them.</summary>
    /// <param name="body">The request.</param>
    /// <returns>204, or 400.</returns>
    [HttpPost("Settings")]
    [Authorize(Policy = "RequiresElevation")]
    public IActionResult Settings([FromBody] OtSettingsRequest body)
    {
        var plugin = Plugin.Instance;
        if (plugin is null)
        {
            return StatusCode(503);
        }

        string? err = null;
        var b = (body.OauthBase ?? string.Empty).Trim().TrimEnd('/');
        var i = (body.Issuer ?? string.Empty).Trim().TrimEnd('/');
        var j = (body.JwksUrl ?? string.Empty).Trim();
        foreach (var u in new[] { b, i, j })
        {
            if (u.Length > 0 && !UrlRules.ValidateBaseUrl(u, out err))
            {
                return BadRequest(new { error = "invalid_url", message = err });
            }
        }

        var cfg = plugin.Configuration;
        cfg.OtOauthBase = b.Length == 0 ? OtEndpoints.DefaultOauthBase : b;
        cfg.OtIssuerUrl = i.Length == 0 ? OtEndpoints.DefaultIssuer : i;
        cfg.OtJwksUrlOverride = j;
        plugin.UpdateConfiguration(cfg);
        return NoContent();
    }
}
