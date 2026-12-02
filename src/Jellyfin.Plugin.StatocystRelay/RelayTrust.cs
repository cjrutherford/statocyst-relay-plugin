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

    /// <summary>Initializes a new instance of the <see cref="RelayDiagnosticsController"/> class.</summary>
    /// <param name="network">Jellyfin's network manager (its LAN/remote classifier).</param>
    /// <param name="svc">Persistent security state.</param>
    public RelayDiagnosticsController(INetworkManager network, RelayServices svc)
    {
        _network = network;
        _svc = svc;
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

    /// <summary>Gets the current pairing code (administrators only).</summary>
    /// <returns>The code and its state.</returns>
    [HttpGet("Pairing/Code")]
    [Authorize(Policy = "RequiresElevation")]
    public IActionResult GetCode() => Ok(CodeView());

    /// <summary>Rotates the pairing code now (administrators only).</summary>
    /// <returns>The new code.</returns>
    [HttpPost("Pairing/Code")]
    [Authorize(Policy = "RequiresElevation")]
    public IActionResult NewCode()
    {
        _svc.Codes.Rotate();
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

    private object CodeView()
    {
        var c = _svc.Codes.Current;
        return new { code = c.Display, expiresAt = c.ExpiresAt, attemptsLeft = c.AttemptsLeft, generation = _svc.Codes.Generation };
    }
}
