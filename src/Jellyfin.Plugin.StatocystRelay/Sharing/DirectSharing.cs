using System.Text.Json;
using Jellyfin.Plugin.StatocystRelay.Http;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using MediaBrowser.Common.Net;

namespace Jellyfin.Plugin.StatocystRelay.Sharing;

/// <summary>Singleton wiring of direct sharing (sender service and recipient handler), created by the service registrator.</summary>
public sealed class DirectSharing
{
    internal DirectSharing(DirectShareService service, ShareHandler handler)
    {
        Service = service;
        Handler = handler;
    }

    internal DirectShareService Service { get; }

    internal ShareHandler Handler { get; }
}

/// <summary>Body of POST /StatocystRelay/DirectShares.</summary>
/// <param name="ItemId">Audio item id.</param>
/// <param name="ExpiresInHours">Lifetime, 1..720 (default 168).</param>
public sealed record DirectShareRequest(string? ItemId, int? ExpiresInHours);

/// <summary>
/// Sender API of direct sharing. Authenticated by the Jellyfin user's token (Authorization header), verified against Jellyfin itself,
/// so these actions are exposed with <see cref="AllowAnonymousAttribute"/> at the framework level and decide on their own.
/// </summary>
[ApiController]
[Route("StatocystRelay/DirectShares")]
public sealed class DirectSharesController : ControllerBase
{
    private readonly DirectSharing _direct;

    /// <summary>Initializes a new instance of the <see cref="DirectSharesController"/> class.</summary>
    /// <param name="direct">Direct sharing services.</param>
    public DirectSharesController(DirectSharing direct) => _direct = direct;

    /// <summary>Whether direct sharing works on this server and the base URL links would use.</summary>
    /// <param name="ct">Cancellation.</param>
    /// <returns>{enabled, baseUrl, reason}.</returns>
    [HttpGet("Info")]
    [AllowAnonymous]
    public async Task<IActionResult> Info(CancellationToken ct) => Reply(await _direct.Service.InfoAsync(Req(), ct).ConfigureAwait(false));

    /// <summary>Creates a single-use link.</summary>
    /// <param name="body">The request.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>201 {id, url, expiresAt}.</returns>
    [HttpPost]
    [AllowAnonymous]
    public async Task<IActionResult> Create([FromBody] DirectShareRequest body, CancellationToken ct) =>
        Reply(await _direct.Service.CreateAsync(Req(), body.ItemId, body.ExpiresInHours, ct).ConfigureAwait(false));

    /// <summary>Lists the caller's shares.</summary>
    /// <param name="ct">Cancellation.</param>
    /// <returns>Shares.</returns>
    [HttpGet]
    [AllowAnonymous]
    public async Task<IActionResult> List(CancellationToken ct) => Reply(await _direct.Service.ListAsync(Req(), ct).ConfigureAwait(false));

    /// <summary>Revokes one of the caller's shares.</summary>
    /// <param name="id">Share id.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>204 or 404.</returns>
    [HttpDelete("{id}")]
    [AllowAnonymous]
    public async Task<IActionResult> Delete(string id, CancellationToken ct) => Reply(await _direct.Service.DeleteAsync(Req(), id, ct).ConfigureAwait(false));

    private static IActionResult Reply(DirectReply r) => r.Body is null ? new StatusCodeResult(r.Status) : new ObjectResult(r.Body) { StatusCode = r.Status };

    private DirectRequest Req() => new(TokenFrom(Request), Request.Scheme, Request.Host.ToString(), Request.PathBase.Value ?? string.Empty);

    internal static string? TokenFrom(HttpRequest req)
    {
        var a = req.Headers.Authorization.ToString();
        if (a.Length == 0)
        {
            a = req.Headers["X-Emby-Authorization"].ToString();
        }

        int i = a.IndexOf("Token=\"", StringComparison.OrdinalIgnoreCase);
        if (i >= 0)
        {
            int s = i + 7;
            int e = a.IndexOf('"', s);
            if (e > s)
            {
                return a[s..e];
            }
        }

        // "Bearer <token>" and the legacy header, for clients that send them
        if (a.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) && a.Length > 7)
        {
            return a[7..].Trim();
        }

        var t = req.Headers["X-Emby-Token"].ToString();
        return t.Length > 0 ? t : null;
    }
}

/// <summary>
/// Recipient routes of direct sharing: <c>/StatocystShare/{token}</c> with <c>/play</c>, <c>/stream</c>, <c>/art</c>, <c>/status</c>.
/// Runs on Jellyfin's normal pipeline, so the client address is the one Jellyfin resolved (KnownProxies applies; X-Forwarded-For is not
/// read here). The real work is the same <see cref="ShareHandler"/> the relay uses.
/// </summary>
[ApiController]
[Route("StatocystShare")]
public sealed class DirectShareRecipientController : ControllerBase
{
    private readonly DirectSharing _direct;

    /// <summary>Initializes a new instance of the <see cref="DirectShareRecipientController"/> class.</summary>
    /// <param name="direct">Direct sharing services.</param>
    public DirectShareRecipientController(DirectSharing direct) => _direct = direct;

    /// <summary>Serves a share page, player, stream, art or status.</summary>
    /// <param name="rest">Path below the prefix.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>Nothing: the response is written directly.</returns>
    [AcceptVerbs("GET", "HEAD", "POST")]
    [Route("{**rest}")]
    [AllowAnonymous]
    public async Task<IActionResult> Serve(string? rest, CancellationToken ct)
    {
        var path = DirectRoute.Prefix + "/" + (rest ?? string.Empty);
        var target = path + Request.QueryString.Value;
        var head = new HttpHead { Start1 = Request.Method, Start2 = target, Start3 = "HTTP/1.1" };
        foreach (var h in Request.Headers)
        {
            head.Headers.Add(new(h.Key, h.Value.ToString()));
        }

        // the handler needs the Host exactly as Jellyfin saw it
        if (head.Get("Host") is null)
        {
            head.Headers.Add(new("Host", Request.Host.ToString()));
        }

        var rc = new RequestContext(HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown", null, Request.PathBase.Value ?? string.Empty);
        var res = HttpContext.Response;
        await using var raw = new RawResponseStream(
            (status, headers) =>
            {
                res.StatusCode = status;
                foreach (var kv in headers)
                {
                    if (kv.Key.Equals("Connection", StringComparison.OrdinalIgnoreCase))
                    {
                        continue; // not allowed on HTTP/2; Kestrel closes or chunks as needed
                    }

                    if (kv.Key.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase))
                    {
                        res.Headers.Append("Set-Cookie", kv.Value);
                    }
                    else
                    {
                        res.Headers[kv.Key] = kv.Value;
                    }
                }
            },
            res.Body);
        await _direct.Handler.HandleShareAsync(rc, head, path, raw, ct).ConfigureAwait(false);
        await raw.FlushAsync(ct).ConfigureAwait(false);
        return new EmptyResult();
    }
}

/// <summary>Builds the direct-sharing singleton from Jellyfin's services.</summary>
internal static class DirectSharingFactory
{
    public static DirectSharing Create(RelayServices svc, IShareMedia media, MediaBrowser.Common.Configuration.IConfigurationManager config, Microsoft.Extensions.Logging.ILogger log)
    {
        string Local() => Plugin.Instance?.Configuration.JellyfinUrl ?? "http://127.0.0.1:8096";
        bool Allowed() => Plugin.Instance?.Configuration.AllowSongSharing ?? true;
        string? Configured() => Plugin.Instance?.Configuration.PublicUrl;
        string? Published() => PublishedServerUrl(config);
        var auth = new JellyfinShareAuthorizer(Local, log);
        var basePath = new Uri(Local()).AbsolutePath;
        var service = new DirectShareService(svc.Shares, auth, Allowed, Configured, Published, log);
        // deep link host: the configured public host when there is one, else the Host header of the request
        string? PublicHostName()
        {
            var b = PublicHost.HttpsBase(Configured()) ?? PublicHost.HttpsBase(Published());
            return b is null ? null : new Uri(b).Authority;
        }

        var handler = new ShareHandler(svc.Shares, media, auth, Allowed, PublicHostName, basePath, log, prefix: DirectRoute.Prefix, mode: ShareModes.Direct);
        return new DirectSharing(service, handler);
    }

    /// <summary>Jellyfin's PublishedServerUrl: the JELLYFIN_PublishedServerUrl environment variable, else a catch-all entry of the network settings.</summary>
    internal static string? PublishedServerUrl(MediaBrowser.Common.Configuration.IConfigurationManager config)
    {
        var env = Environment.GetEnvironmentVariable("JELLYFIN_PublishedServerUrl");
        if (!string.IsNullOrWhiteSpace(env))
        {
            return env;
        }

        try
        {
            var net = config.GetNetworkConfiguration();
            foreach (var e in net.PublishedServerUriBySubnet ?? Array.Empty<string>())
            {
                int eq = e.IndexOf('=');
                if (eq > 0 && e[..eq].Trim().ToLowerInvariant() is "all" or "external")
                {
                    return e[(eq + 1)..].Trim();
                }
            }
        }
        catch (Exception ex) when (ex is InvalidCastException or NullReferenceException or InvalidOperationException)
        {
            // the network configuration section is optional
        }

        return null;
    }
}
