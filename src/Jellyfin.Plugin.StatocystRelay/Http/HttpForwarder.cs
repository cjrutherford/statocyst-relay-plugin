using System.Net.Sockets;
using System.Text;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.StatocystRelay.Http;

/// <summary>
/// Minimal HTTP/1.1 reverse proxy for one decrypted client connection. Forwards to a single configured
/// upstream, one upstream TCP connection per request, streaming bodies in both directions.
/// </summary>
public sealed class HttpForwarder
{
    private readonly Uri _upstream;
    private readonly ILogger _log;

    public HttpForwarder(Uri upstream, ILogger log)
    {
        _upstream = upstream;
        _log = log;
        BasePath = upstream.AbsolutePath.TrimEnd('/');
    }

    public string BasePath { get; }

    /// <summary>Gets or sets an optional in-process trust secret sent to Jellyfin as X-Statocyst-Relay-Auth.</summary>
    public string? SecretHeader { get; set; }

    public async Task ServeAsync(Stream client, string clientIp, CancellationToken ct)
    {
        var cio = new BufferedIo(client);
        while (!ct.IsCancellationRequested)
        {
            HttpHead req;
            try
            {
                var raw = await cio.ReadHeadAsync(HttpHeadParser.MaxHeadBytes, ct).ConfigureAwait(false);
                if (raw is null)
                {
                    return;
                }

                req = HttpHeadParser.ParseRequest(raw, BasePath.Length == 0 ? "/" : BasePath);
            }
            catch (RelayHttpException ex)
            {
                _log.LogWarning("rejecting request from {Ip}: {Msg}", clientIp, ex.Message);
                await WriteErrorAsync(client, ex.Status, ex.Message, ct).ConfigureAwait(false);
                return;
            }

            bool keepAlive;
            try
            {
                keepAlive = await ProxyOneAsync(cio, client, req, clientIp, ct).ConfigureAwait(false);
            }
            catch (RelayHttpException ex)
            {
                await WriteErrorAsync(client, ex.Status, ex.Message, ct).ConfigureAwait(false);
                return;
            }
            catch (SocketException ex)
            {
                _log.LogWarning("upstream connect failed: {Msg}", ex.Message);
                await WriteErrorAsync(client, 502, "upstream unavailable", ct).ConfigureAwait(false);
                return;
            }

            if (!keepAlive)
            {
                return;
            }
        }
    }

    private async Task<bool> ProxyOneAsync(BufferedIo cio, Stream client, HttpHead req, string clientIp, CancellationToken ct)
    {
        bool upgrade = req.HasToken("Connection", "upgrade") && req.Get("Upgrade") is not null;
        using var tcp = new TcpClient { NoDelay = true };
        await tcp.ConnectAsync(_upstream.Host, _upstream.Port, ct).ConfigureAwait(false);
        var up = tcp.GetStream();
        var uio = new BufferedIo(up);

        var head = HttpHeadParser.BuildUpstreamRequest(req, clientIp, req.Get("Host"), upgrade, SecretHeader);
        await up.WriteAsync(head, ct).ConfigureAwait(false);

        // Request body (streamed).
        if (req.IsChunked())
        {
            await cio.CopyChunkedAsync(up, ct).ConfigureAwait(false);
        }
        else if (req.ContentLength() is { } cl && cl > 0)
        {
            await cio.CopyExactAsync(up, cl, ct).ConfigureAwait(false);
        }

        // Response head(s); forward interim 1xx as-is.
        HttpHead res;
        while (true)
        {
            var raw = await uio.ReadHeadAsync(HttpHeadParser.MaxHeadBytes, ct).ConfigureAwait(false)
                      ?? throw new RelayHttpException(502, "upstream closed without response");
            res = HttpHeadParser.ParseResponse(raw);
            if (res.Status is >= 100 and < 200)
            {
                await client.WriteAsync(raw, ct).ConfigureAwait(false);
                if (res.Status != 101)
                {
                    continue;
                }

                break;
            }

            await client.WriteAsync(HttpHeadParser.BuildClientResponse(res), ct).ConfigureAwait(false);
            break;
        }

        if (res.Status == 101)
        {
            // Protocol switch: pipe both directions until either closes.
            var a = cio.CopyAllAsync(up, ct);
            var b = uio.CopyAllAsync(client, ct);
            await Task.WhenAny(a, b).ConfigureAwait(false);
            return false;
        }

        bool noBody = req.Method == "HEAD" || res.Status is 204 or 304;
        bool untilClose = false;
        if (!noBody)
        {
            if (res.IsChunked())
            {
                await uio.CopyChunkedAsync(client, ct).ConfigureAwait(false);
            }
            else if (res.ContentLength() is { } n)
            {
                await uio.CopyExactAsync(client, n, ct).ConfigureAwait(false);
            }
            else
            {
                untilClose = true;
                await uio.CopyAllAsync(client, ct).ConfigureAwait(false);
            }
        }

        await client.FlushAsync(ct).ConfigureAwait(false);
        bool clientClose = req.HasToken("Connection", "close") || (req.Version == "HTTP/1.0" && !req.HasToken("Connection", "keep-alive"));
        return !(untilClose || clientClose);
    }

    private static async Task WriteErrorAsync(Stream client, int status, string msg, CancellationToken ct)
    {
        try
        {
            var body = Encoding.ASCII.GetBytes(msg);
            var head = $"HTTP/1.1 {status} {Reason(status)}\r\nContent-Type: text/plain\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n";
            await client.WriteAsync(Encoding.ASCII.GetBytes(head), ct).ConfigureAwait(false);
            await client.WriteAsync(body, ct).ConfigureAwait(false);
            await client.FlushAsync(ct).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // client already gone
        }
    }

    private static string Reason(int s) => s switch
    {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        505 => "HTTP Version Not Supported",
        _ => "Error",
    };
}
