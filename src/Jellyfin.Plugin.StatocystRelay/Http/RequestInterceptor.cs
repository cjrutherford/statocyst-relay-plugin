using Jellyfin.Plugin.StatocystRelay.Devices;

namespace Jellyfin.Plugin.StatocystRelay.Http;

/// <summary>What the forwarder should do after an interceptor looked at a request.</summary>
internal enum InterceptResult
{
    /// <summary>Not handled: forward to Jellyfin as today.</summary>
    Forward,

    /// <summary>Answered completely; the connection may serve the next request.</summary>
    KeepAlive,

    /// <summary>Answered (or not) and the connection must end now.</summary>
    Close,
}

/// <summary>Who is on the other end of the decrypted connection.</summary>
/// <param name="ClientIp">Client address supplied by the broker.</param>
/// <param name="Device">The paired device, or null for an anonymous connection (no valid device certificate).</param>
internal sealed record RequestContext(string ClientIp, DeviceRecord? Device, string PathBase = "");

/// <summary>Sees each request before it is forwarded and may answer it itself or end the connection.</summary>
internal interface IRequestInterceptor
{
    /// <summary>Handles one request. Must consume the request body when it answers.</summary>
    /// <param name="rc">Connection context.</param>
    /// <param name="req">Parsed head.</param>
    /// <param name="cio">Buffered reader positioned at the body.</param>
    /// <param name="client">Writer to the client.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>What to do next.</returns>
    Task<InterceptResult> HandleAsync(RequestContext rc, HttpHead req, BufferedIo cio, Stream client, CancellationToken ct);
}
