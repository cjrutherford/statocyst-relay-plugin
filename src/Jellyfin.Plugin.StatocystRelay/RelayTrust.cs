using System.Net;
using System.Security.Cryptography;
using System.Text;
using MediaBrowser.Common.Net;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace Jellyfin.Plugin.StatocystRelay;

/// <summary>Per-process secret shared by the forwarder and the in-process trust middleware.</summary>
public static class RelaySecret
{
    /// <summary>Request header carrying the secret from the forwarder to the middleware.</summary>
    public const string HeaderName = "X-Statocyst-Relay-Auth";

    /// <summary>HttpContext.Items key set when a request presented the secret.</summary>
    public const string TrustedItem = "StatocystRelay.Trusted";

    /// <summary>Gets the 256-bit random secret, generated once per process and held only in memory.</summary>
    public static string Value { get; } = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
}

/// <summary>
/// Places a middleware ahead of Jellyfin's pipeline: when (and only when) a request carries the in-memory per-process
/// secret, <c>Connection.RemoteIpAddress</c> is set from X-Forwarded-For. The secret header is always removed so Jellyfin
/// never sees it. Other local processes cannot know the secret, so they cannot spoof client addresses, and the admin's
/// KnownProxies is left alone.
/// </summary>
public sealed class RelayTrustStartupFilter : IStartupFilter
{
    /// <inheritdoc />
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.Use(async (ctx, nxt) =>
        {
            var presented = ctx.Request.Headers[RelaySecret.HeaderName].ToString();
            ctx.Request.Headers.Remove(RelaySecret.HeaderName);
            if (presented.Length > 0
                && CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(presented), Encoding.ASCII.GetBytes(RelaySecret.Value)))
            {
                ctx.Items[RelaySecret.TrustedItem] = true;
                var xff = ctx.Request.Headers["X-Forwarded-For"].ToString();
                if (IPAddress.TryParse(xff, out var ip))
                {
                    ctx.Connection.RemoteIpAddress = ip;
                    ctx.Request.Headers.Remove("X-Forwarded-For"); // consumed
                }
            }

            await nxt(ctx).ConfigureAwait(false);
        });
        next(app);
    };
}

/// <summary>Plugin-registered endpoints used by the startup self-test and the config page.</summary>
[ApiController]
[Route("StatocystRelay")]
public sealed class RelayDiagnosticsController : ControllerBase
{
    private readonly INetworkManager _network;
    private readonly RelayServices _svc;
    private readonly Connector.ConnectorLifecycle _lifecycle;

    /// <summary>Initializes a new instance of the <see cref="RelayDiagnosticsController"/> class.</summary>
    /// <param name="network">Jellyfin's network manager (its LAN/remote classifier).</param>
    /// <param name="svc">Persistent security state.</param>
    /// <param name="lifecycle">The connector lifecycle.</param>
    public RelayDiagnosticsController(INetworkManager network, RelayServices svc, Connector.ConnectorLifecycle lifecycle)
    {
        _network = network;
        _svc = svc;
        _lifecycle = lifecycle;
    }

    /// <summary>
    /// Reports how Jellyfin's own pipeline classifies the caller. Only answers requests that carried the relay secret.
    /// Runs at the end of the full pipeline, so it also proves nothing downstream resets the client address.
    /// </summary>
    /// <returns>200 with the X-Statocyst-SelfTest header, or 404 for untrusted callers.</returns>
    [HttpGet("SelfTest")]
    [AllowAnonymous]
    public IActionResult SelfTest()
    {
        if (HttpContext.Items[RelaySecret.TrustedItem] is not true)
        {
            return NotFound();
        }

        var ip = HttpContext.Connection.RemoteIpAddress;
        bool local = ip is not null && _network.IsInLocalNetwork(ip);
        Response.Headers["X-Statocyst-SelfTest"] = $"remote={ip};local={(local ? "true" : "false")}";
        return Ok();
    }

    /// <summary>Relay status for the config page (administrators only).</summary>
    /// <returns>The status snapshot.</returns>
    [HttpGet("Status")]
    [Authorize(Policy = "RequiresElevation")]
    public IActionResult Status() => Ok(RelayStatus.Current);

    /// <summary>Replaces the link code (administrators only).</summary>
    /// <returns>The status snapshot, or an error.</returns>
    [HttpPost("LinkCode")]
    [Authorize(Policy = "RequiresElevation")]
    public async Task<IActionResult> NewLinkCode(CancellationToken ct)
    {
        try
        {
            await _lifecycle.RotateLinkCodeAsync(ct).ConfigureAwait(false);
            return Ok(RelayStatus.Current);
        }
        catch (Connector.ConnectorHttpException e)
        {
            return StatusCode(e.Status is 409 or 429 or 401 ? e.Status : 502, new { error = e.Error ?? "control_plane_error", message = e.Message });
        }
        catch (InvalidOperationException e)
        {
            return StatusCode(409, new { error = "not_registered", message = e.Message });
        }
    }

    /// <summary>Turns the relay on or off (administrators only). Off disconnects the tunnel and stops polling.</summary>
    /// <param name="body">The request.</param>
    /// <returns>The status snapshot.</returns>
    [HttpPost("Enabled")]
    [Authorize(Policy = "RequiresElevation")]
    public IActionResult SetEnabled([FromBody] EnabledRequest body)
    {
        var plugin = Plugin.Instance;
        if (plugin is null)
        {
            return StatusCode(503);
        }

        var cfg = plugin.Configuration;
        cfg.Enabled = body.Enabled;
        plugin.UpdateConfiguration(cfg);
        _lifecycle.Wake();
        RelayStatus.Update(d => d with { Enabled = body.Enabled });
        return Ok(RelayStatus.Current);
    }

    /// <summary>Saves the advanced URLs after validating them (administrators only).</summary>
    /// <param name="body">The request.</param>
    /// <returns>204, or 400 with the reason.</returns>
    [HttpPost("Settings")]
    [Authorize(Policy = "RequiresElevation")]
    public IActionResult SaveSettings([FromBody] SettingsRequest body)
    {
        var plugin = Plugin.Instance;
        if (plugin is null)
        {
            return StatusCode(503);
        }

        string? err = null;
        var cp = (body.ControlPlaneUrl ?? string.Empty).Trim();
        var dash = (body.DashboardUrl ?? string.Empty).Trim();
        if ((cp.Length > 0 && !Connector.UrlRules.ValidateBaseUrl(cp, out err)) || (dash.Length > 0 && !Connector.UrlRules.ValidateBaseUrl(dash, out err)))
        {
            return BadRequest(new { error = "invalid_url", message = err });
        }

        var cfg = plugin.Configuration;
        cfg.ControlPlaneUrl = cp.TrimEnd('/');
        cfg.DashboardUrl = dash.TrimEnd('/');
        if (body.PublicUrl is not null)
        {
            var pub = body.PublicUrl.Trim();
            if (pub.Length > 0 && Sharing.PublicHost.HttpsBase(pub) is null)
            {
                return BadRequest(new { error = "invalid_url", message = "The public address must be an https URL." });
            }

            cfg.PublicUrl = pub.Length == 0 ? string.Empty : Sharing.PublicHost.HttpsBase(pub)!;
        }

        plugin.UpdateConfiguration(cfg);
        _lifecycle.Wake();
        return NoContent();
    }

    /// <summary>Gets the current pairing code (administrators only).</summary>
    /// <returns>The code and its state.</returns>
    [HttpGet("Pairing/Code")]
    [Authorize(Policy = "RequiresElevation")]
    public IActionResult GetCode()
    {
        _svc.Codes.Arm();
        return Ok(CodeView());
    }

    /// <summary>Rotates the pairing code now (administrators only).</summary>
    /// <returns>The new code.</returns>
    [HttpPost("Pairing/Code")]
    [Authorize(Policy = "RequiresElevation")]
    public IActionResult NewCode()
    {
        _svc.Codes.Rotate();
        _svc.Codes.Arm();
        return Ok(CodeView());
    }

    /// <summary>Lists paired devices (administrators only).</summary>
    /// <returns>Devices.</returns>
    [HttpGet("Devices")]
    [Authorize(Policy = "RequiresElevation")]
    public IActionResult Devices() => Ok(_svc.Devices.List().Select(d => new
    {
        id = d.Id,
        name = d.Name,
        spkiSha256 = d.SpkiSha256,
        pairedAt = d.PairedAt,
        lastSeen = d.LastSeen,
        certNotAfter = d.CertNotAfter,
        connections = _svc.Devices.LiveConnections(d.Id),
    }));

    /// <summary>Revokes a device now and closes its live connections (administrators only).</summary>
    /// <param name="id">Device id.</param>
    /// <returns>204, or 404.</returns>
    [HttpDelete("Devices/{id}")]
    [Authorize(Policy = "RequiresElevation")]
    public IActionResult Revoke(string id) => _svc.Devices.Revoke(id) ? NoContent() : NotFound();

    /// <summary>Gets whether song sharing is on (administrators only).</summary>
    /// <returns>The setting.</returns>
    [HttpGet("Sharing")]
    [Authorize(Policy = "RequiresElevation")]
    public IActionResult GetSharing() => Ok(new { enabled = Plugin.Instance?.Configuration.AllowSongSharing ?? true });

    /// <summary>Turns song sharing on or off (administrators only). Off: all links stop working and the sender API refuses.</summary>
    /// <param name="body">The request.</param>
    /// <returns>The setting.</returns>
    [HttpPost("Sharing")]
    [Authorize(Policy = "RequiresElevation")]
    public IActionResult SetSharing([FromBody] EnabledRequest body)
    {
        var plugin = Plugin.Instance;
        if (plugin is null)
        {
            return StatusCode(503);
        }

        var cfg = plugin.Configuration;
        cfg.AllowSongSharing = body.Enabled;
        plugin.UpdateConfiguration(cfg);
        return Ok(new { enabled = cfg.AllowSongSharing });
    }

    /// <summary>Lists all active share links of all devices (administrators only). Tokens are never stored, so none are shown.</summary>
    /// <returns>Shares.</returns>
    [HttpGet("Shares/All")]
    [Authorize(Policy = "RequiresElevation")]
    public IActionResult AllShares()
    {
        var names = _svc.Devices.List().ToDictionary(d => d.Id, d => d.Name);
        var now = DateTimeOffset.UtcNow;
        return Ok(_svc.Shares.List(null).Select(s => new
        {
            id = s.Id,
            itemId = s.ItemId,
            title = s.Title,
            artist = s.Artist,
            deviceId = s.DeviceId,
            deviceName = s.Mode == Sharing.ShareModes.Direct ? null : names.TryGetValue(s.DeviceId, out var n) ? n : null,
            userId = s.Mode == Sharing.ShareModes.Direct ? s.UserId : null,
            mode = s.Mode,
            createdAt = s.CreatedAt,
            expiresAt = s.ExpiresAt,
            consumedAt = s.ConsumedAt,
            status = s.ConsumedAt is not null ? "played" : s.ExpiresAt <= now ? "expired" : "active",
        }));
    }

    /// <summary>Revokes any share link (administrators only).</summary>
    /// <param name="id">Share id.</param>
    /// <returns>204, or 404.</returns>
    [HttpDelete("Shares/All/{id}")]
    [Authorize(Policy = "RequiresElevation")]
    public IActionResult RevokeShare(string id) => _svc.Shares.Revoke(id.ToLowerInvariant(), null) ? NoContent() : NotFound();

    private object CodeView()
    {
        var c = _svc.Codes.Current;
        return new { code = c.Display, expiresAt = c.ExpiresAt, attemptsLeft = c.AttemptsLeft, generation = _svc.Codes.Generation };
    }
}

/// <summary>Body of POST /StatocystRelay/Enabled.</summary>
/// <param name="Enabled">The new state.</param>
public sealed record EnabledRequest(bool Enabled);

/// <summary>Body of POST /StatocystRelay/Settings.</summary>
/// <param name="ControlPlaneUrl">Control plane URL override (empty: default).</param>
/// <param name="DashboardUrl">Dashboard URL override (empty: default).</param>
/// <param name="PublicUrl">Public https address for direct share links (null: unchanged, empty: derive).</param>
public sealed record SettingsRequest(string? ControlPlaneUrl, string? DashboardUrl, string? PublicUrl = null);
