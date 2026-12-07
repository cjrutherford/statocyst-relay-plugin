using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Jellyfin.Plugin.StatocystRelay.Connector;

/// <summary>Result of <c>POST /v1/connectors/register</c>.</summary>
/// <param name="ConnectorId">Connector id.</param>
/// <param name="TunnelId">Tunnel id (host label).</param>
/// <param name="ConnectorToken">Bearer token (secret).</param>
/// <param name="LinkCode">Link code, <c>XXXX-XXXX</c>.</param>
/// <param name="LinkCodeExpiresAt">When the code expires.</param>
public sealed record RegisterResult(string ConnectorId, string TunnelId, string ConnectorToken, string LinkCode, DateTimeOffset? LinkCodeExpiresAt);

/// <summary>Result of <c>POST /v1/connectors/link-code</c>.</summary>
/// <param name="LinkCode">New link code.</param>
/// <param name="LinkCodeExpiresAt">Expiry.</param>
public sealed record LinkCodeResult(string LinkCode, DateTimeOffset? LinkCodeExpiresAt);

/// <summary>Result of <c>POST /v1/connectors/claim</c>.</summary>
/// <param name="AccountLinked">True when the connector is now linked to the account.</param>
/// <param name="ConnectorId">The tunnel id (same value as <c>id</c> in <c>/v1/me/connectors</c>).</param>
/// <param name="TunnelUrl">The public tunnel URL.</param>
public sealed record ClaimResult(
    [property: System.Text.Json.Serialization.JsonPropertyName("account_linked")] bool AccountLinked,
    [property: System.Text.Json.Serialization.JsonPropertyName("connector_id")] string? ConnectorId,
    [property: System.Text.Json.Serialization.JsonPropertyName("tunnel_url")] string? TunnelUrl);

/// <summary>Usage counters of the current month.</summary>
public sealed record UsageInfo(string? Month, long BytesIn, long BytesOut);

/// <summary>Plan limits.</summary>
public sealed record LimitsInfo(int ConcurrentStreams, long MonthlyBytes, int RateMbit);

/// <summary>Result of <c>GET /v1/connectors/self</c>.</summary>
public sealed record SelfResult
{
    public string State { get; init; } = "unlinked";

    public string? ConnectorId { get; init; }

    public string? TunnelId { get; init; }

    public string? Hostname { get; init; }

    public bool Entitled { get; init; }

    public DateTimeOffset? Until { get; init; }

    public string? Reason { get; init; }

    public string? AccountEmail { get; init; }

    public DateTimeOffset? LinkCodeExpiresAt { get; init; }

    public UsageInfo? Usage { get; init; }

    public LimitsInfo? Limits { get; init; }

    public int PollSeconds { get; init; }

    /// <summary>Gets when the current connector token was issued; the plugin rotates it after 30 days.</summary>
    public DateTimeOffset? TokenIssuedAt { get; init; }

    /// <summary>Gets a value indicating whether an operator forced token rotation.</summary>
    public bool RotateToken { get; init; }

    /// <summary>Gets the operator hold, if any.</summary>
    public SuspensionInfo? Suspension { get; init; }

    public bool Linked => State == "linked";
}

/// <summary>Why the relay is on operator hold (suspension in <c>self</c>).</summary>
/// <param name="Scope">account or connector.</param>
/// <param name="Reason">Closed code: abuse, terms, billing or security.</param>
/// <param name="Message">Text for the Jellyfin admin.</param>
public sealed record SuspensionInfo(string? Scope, string? Reason, string? Message);

/// <summary>Result of <c>POST /v1/connectors/rotate-token</c>.</summary>
/// <param name="ConnectorToken">The new bearer token (secret).</param>
/// <param name="PreviousValidSeconds">How long the old token keeps working.</param>
public sealed record RotateResult(string ConnectorToken, int PreviousValidSeconds);

/// <summary>A control-plane call that returned an error status (or could not be made).</summary>
public sealed class ConnectorHttpException : Exception
{
    /// <summary>Initializes a new instance of the <see cref="ConnectorHttpException"/> class.</summary>
    /// <param name="status">HTTP status, 0 for a network failure.</param>
    /// <param name="error">The <c>error</c> code from the body.</param>
    /// <param name="reason">The <c>reason</c> from the body.</param>
    /// <param name="retryAfter">Retry-After, if sent.</param>
    /// <param name="message">Message (never contains the token).</param>
    public ConnectorHttpException(int status, string? error, string? reason, TimeSpan? retryAfter, string message)
        : base(message)
    {
        Status = status;
        Error = error;
        Reason = reason;
        RetryAfter = retryAfter;
    }

    public int Status { get; }

    public string? Error { get; }

    public string? Reason { get; }

    public TimeSpan? RetryAfter { get; }

    /// <summary>Gets a value indicating whether this is a 5xx or network failure (retry with backoff).</summary>
    public bool Transient => Status == 0 || Status >= 500;
}

/// <summary>The plugin-facing control-plane API (docs/connector-api.md).</summary>
public interface IConnectorApi
{
    Task<RegisterResult> RegisterAsync(string baseUrl, string? pluginVersion, string? jellyfinVersion, CancellationToken ct);

    Task<LinkCodeResult> NewLinkCodeAsync(string baseUrl, string token, CancellationToken ct);

    Task<SelfResult> SelfAsync(string baseUrl, string token, string? pluginVersion, string? jellyfinVersion, CancellationToken ct);

    /// <summary>Links this connector to the OT account that owns <paramref name="otAccessToken"/> (connector-authenticated, like the link code).</summary>
    Task<ClaimResult> ClaimAsync(string baseUrl, string token, string otAccessToken, CancellationToken ct);

    /// <summary>Swaps the bearer token for a new one; the old one keeps working for a few minutes.</summary>
    Task<RotateResult> RotateTokenAsync(string baseUrl, string token, CancellationToken ct);

    /// <summary>Requests the certificate; returns the PEM chain.</summary>
    Task<string> CertificateAsync(string baseUrl, string connectorId, string token, string csrPem, CancellationToken ct);
}

/// <summary>HTTP implementation of <see cref="IConnectorApi"/>. The bearer token is only ever put in the Authorization header.</summary>
public sealed class ConnectorApi : IConnectorApi
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly HttpClient _http;

    /// <summary>Initializes a new instance of the <see cref="ConnectorApi"/> class.</summary>
    /// <param name="http">Client (infinite timeout; each call applies its own).</param>
    public ConnectorApi(HttpClient http) => _http = http;

    /// <summary>Creates an HTTP client that trusts the system roots plus the optional extra PEM bundle.</summary>
    /// <param name="extraRootsFile">Optional PEM bundle (dev/staging).</param>
    /// <returns>The client.</returns>
    public static HttpClient CreateClient(string? extraRootsFile)
    {
        var handler = new SocketsHttpHandler
        {
            SslOptions = { RemoteCertificateValidationCallback = TrustValidator.Create(extraRootsFile) },
            ConnectTimeout = TimeSpan.FromSeconds(10),
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            AllowAutoRedirect = false, // a redirect could carry the connector bearer token to another host
        };
        return new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan, MaxResponseContentBufferSize = 1 << 20 };
    }

    public Task<RegisterResult> RegisterAsync(string baseUrl, string? pluginVersion, string? jellyfinVersion, CancellationToken ct) =>
        SendAsync<RegisterResult>(HttpMethod.Post, baseUrl, "/v1/connectors/register", null, new { pluginVersion, jellyfinVersion }, null, TimeSpan.FromSeconds(30), ct);

    public Task<LinkCodeResult> NewLinkCodeAsync(string baseUrl, string token, CancellationToken ct) =>
        SendAsync<LinkCodeResult>(HttpMethod.Post, baseUrl, "/v1/connectors/link-code", token, new { }, null, TimeSpan.FromSeconds(30), ct);

    public Task<SelfResult> SelfAsync(string baseUrl, string token, string? pluginVersion, string? jellyfinVersion, CancellationToken ct) =>
        SendAsync<SelfResult>(HttpMethod.Get, baseUrl, "/v1/connectors/self", token, null, h =>
        {
            if (!string.IsNullOrEmpty(pluginVersion))
            {
                h.TryAddWithoutValidation("X-Plugin-Version", pluginVersion);
            }

            if (!string.IsNullOrEmpty(jellyfinVersion))
            {
                h.TryAddWithoutValidation("X-Jellyfin-Version", jellyfinVersion);
            }
        }, TimeSpan.FromSeconds(30), ct);

    public Task<ClaimResult> ClaimAsync(string baseUrl, string token, string otAccessToken, CancellationToken ct) =>
        SendAsync<ClaimResult>(HttpMethod.Post, baseUrl, "/v1/connectors/claim", token, new Dictionary<string, string> { ["ot_access_token"] = otAccessToken }, null, TimeSpan.FromSeconds(30), ct);

    public Task<RotateResult> RotateTokenAsync(string baseUrl, string token, CancellationToken ct) =>
        SendAsync<RotateResult>(HttpMethod.Post, baseUrl, "/v1/connectors/rotate-token", token, new { }, null, TimeSpan.FromSeconds(30), ct);

    public async Task<string> CertificateAsync(string baseUrl, string connectorId, string token, string csrPem, CancellationToken ct)
    {
        var r = await SendAsync<CertResponse>(HttpMethod.Post, baseUrl, $"/v1/connectors/{Uri.EscapeDataString(connectorId)}/certificate", token, new { csr = csrPem }, null, TimeSpan.FromMinutes(3), ct).ConfigureAwait(false);
        return string.IsNullOrEmpty(r.Chain) ? throw new ConnectorHttpException(200, null, null, null, "no chain in certificate response") : r.Chain;
    }

    private sealed record CertResponse(string? Chain);

    private async Task<T> SendAsync<T>(HttpMethod method, string baseUrl, string path, string? token, object? body, Action<HttpRequestHeaders>? headers, TimeSpan timeout, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(method, baseUrl.TrimEnd('/') + path);
        if (token is not null)
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        headers?.Invoke(req.Headers);
        if (body is not null)
        {
            req.Content = new StringContent(JsonSerializer.Serialize(body, Json), Encoding.UTF8, "application/json");
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        HttpResponseMessage res;
        string text;
        try
        {
            res = await _http.SendAsync(req, cts.Token).ConfigureAwait(false);
            text = await res.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException && !ct.IsCancellationRequested)
        {
            throw new ConnectorHttpException(0, null, null, null, "control plane unreachable: " + ex.Message);
        }

        using (res)
        {
            if (!res.IsSuccessStatusCode)
            {
                string? error = null, reason = null;
                try
                {
                    using var d = JsonDocument.Parse(text);
                    error = d.RootElement.TryGetProperty("error", out var e) ? e.GetString() : null;
                    reason = d.RootElement.TryGetProperty("reason", out var r) ? r.GetString() : null;
                }
                catch (JsonException)
                {
                }

                TimeSpan? retry = res.Headers.RetryAfter?.Delta;
                throw new ConnectorHttpException((int)res.StatusCode, error, reason, retry, $"control plane {path} returned {(int)res.StatusCode} {error}".TrimEnd());
            }

            try
            {
                return JsonSerializer.Deserialize<T>(text, Json) ?? throw new JsonException("empty body");
            }
            catch (JsonException ex)
            {
                throw new ConnectorHttpException((int)HttpStatusCode.OK, null, null, null, "bad control plane response: " + ex.Message);
            }
        }
    }
}
