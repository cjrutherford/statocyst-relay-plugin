using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Jellyfin.Plugin.StatocystRelay.Connector;

namespace Jellyfin.Plugin.StatocystRelay.Ot;

/// <summary>Where Optimistic Tanuki lives (all configurable in plugin settings; defaults are production).</summary>
/// <param name="OauthBase">Base of the OAuth endpoints, no trailing slash.</param>
/// <param name="Issuer">Expected token issuer.</param>
/// <param name="JwksUrl">JWKS URL.</param>
public sealed record OtEndpoints(string OauthBase, string Issuer, string JwksUrl)
{
    /// <summary>Production OAuth base.</summary>
    public const string DefaultOauthBase = "https://optimistic-tanuki.com/api/oauth";

    /// <summary>Production issuer.</summary>
    public const string DefaultIssuer = "https://optimistic-tanuki.com";

    /// <summary>Builds the effective endpoints from plugin settings (blank values mean the defaults).</summary>
    /// <param name="oauthBase">Configured base.</param>
    /// <param name="issuer">Configured issuer.</param>
    /// <param name="jwksOverride">Configured JWKS URL.</param>
    /// <returns>The endpoints.</returns>
    public static OtEndpoints From(string? oauthBase, string? issuer, string? jwksOverride)
    {
        var b = string.IsNullOrWhiteSpace(oauthBase) ? DefaultOauthBase : oauthBase.Trim().TrimEnd('/');
        var i = string.IsNullOrWhiteSpace(issuer) ? DefaultIssuer : issuer.Trim().TrimEnd('/');
        var j = string.IsNullOrWhiteSpace(jwksOverride) ? b + "/jwks.json" : jwksOverride.Trim();
        return new OtEndpoints(b, i, j);
    }
}

/// <summary>The linked account as stored in plugin configuration.</summary>
/// <param name="Sub">OT user id.</param>
/// <param name="Issuer">Issuer recorded at link time.</param>
/// <param name="JwksUrl">JWKS URL recorded at link time.</param>
/// <param name="Email">Owner email for display.</param>
public sealed record OtAccount(string Sub, string Issuer, string JwksUrl, string Email);

/// <summary>Plugin configuration as seen by the sign-in logic (tests use an in-memory one).</summary>
public interface IOtConfig
{
    /// <summary>Gets the effective OT endpoints.</summary>
    OtEndpoints Endpoints { get; }

    /// <summary>Gets the linked account, or null.</summary>
    OtAccount? Account { get; }

    /// <summary>Gets the name OT shows on its approval page.</summary>
    string ClientName { get; }

    /// <summary>Stores (or with null, clears) the linked account.</summary>
    /// <param name="a">The account.</param>
    void SetAccount(OtAccount? a);
}

/// <summary>What the config page needs to show after starting a sign-in. Never contains the device code.</summary>
public sealed record SignInStart(string UserCode, string VerificationUri, string VerificationUriComplete, int Interval, int ExpiresIn);

/// <summary>One poll answer. <see cref="Status"/>: none, pending, denied, expired, linked, error.</summary>
public sealed record SignInPoll(string Status, int Interval = 0, string? Email = null, string? Error = null);

/// <summary>Sign-in state for the page.</summary>
public sealed record SignInStatus(bool Linked, string? Email, SignInStart? Pending);

/// <summary>The OT endpoint refused or could not be reached.</summary>
public sealed class OtSignInException : Exception
{
    /// <summary>Initializes a new instance of the <see cref="OtSignInException"/> class.</summary>
    /// <param name="code">Short error code.</param>
    public OtSignInException(string code)
        : base(code) => Code = code;

    /// <summary>Gets the error code.</summary>
    public string Code { get; }
}

/// <summary>
/// "Sign in with statocyst.app": RFC 8628 device authorization against Optimistic Tanuki, done by the plugin itself (never through the
/// relay). On approval the access token is verified against the JWKS, sent once to the relay's claim endpoint, and then dropped; only
/// <c>sub</c>, issuer, JWKS URL and the email are kept.
/// </summary>
public sealed class OtSignIn
{
    private const string ClientId = "statocyst";
    private const string DeviceGrant = "urn:ietf:params:oauth:grant-type:device_code";

    private readonly HttpClient _http;
    private readonly IOtConfig _cfg;
    private readonly OtJwtVerifier _verifier;
    private readonly Func<string, CancellationToken, Task<ClaimResult>> _claim;
    private readonly Func<DateTimeOffset> _now;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private Flow? _flow;

    /// <summary>Initializes a new instance of the <see cref="OtSignIn"/> class.</summary>
    /// <param name="http">Client for OT (no redirects).</param>
    /// <param name="cfg">Configuration access.</param>
    /// <param name="verifier">Token verifier (shared with pairing).</param>
    /// <param name="claim">Calls the relay claim endpoint.</param>
    /// <param name="now">Clock (tests).</param>
    public OtSignIn(HttpClient http, IOtConfig cfg, OtJwtVerifier verifier, Func<string, CancellationToken, Task<ClaimResult>> claim, Func<DateTimeOffset>? now = null)
    {
        _http = http;
        _cfg = cfg;
        _verifier = verifier;
        _claim = claim;
        _now = now ?? (() => DateTimeOffset.UtcNow);
    }

    /// <summary>Starts a device authorization (replaces any pending one).</summary>
    /// <param name="ct">Cancellation.</param>
    /// <returns>What to show the admin.</returns>
    public async Task<SignInStart> StartAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var ep = _cfg.Endpoints;
            var (status, doc) = await PostFormAsync(ep.OauthBase + "/device/code", new Dictionary<string, string> { ["client_id"] = ClientId, ["client_name"] = _cfg.ClientName }, ct).ConfigureAwait(false);
            using (doc)
            {
                if (status != 200)
                {
                    throw new OtSignInException("device_code_refused");
                }

                var r = doc.RootElement;
                string? S(string n) => r.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
                int I(string n, int def) => r.TryGetProperty(n, out var v) && v.TryGetInt32(out var i) && i > 0 ? i : def;
                var device = S("device_code");
                var user = S("user_code");
                var uri = S("verification_uri");
                var complete = S("verification_uri_complete") ?? uri;
                if (string.IsNullOrEmpty(device) || string.IsNullOrEmpty(user) || user.Length > 32 || uri is null || complete is null
                    || !SameHost(uri, ep.OauthBase) || !SameHost(complete, ep.OauthBase))
                {
                    throw new OtSignInException("bad_device_response");
                }

                var interval = Math.Clamp(I("interval", 5), 1, 60);
                var expires = Math.Clamp(I("expires_in", 600), 30, 1800);
                _flow = new Flow(device, new SignInStart(user, uri, complete, interval, expires), _now().AddSeconds(expires), _now().AddSeconds(interval), interval);
                return _flow.Start;
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Polls the token endpoint (at most once per interval; earlier calls just answer pending).</summary>
    /// <param name="ct">Cancellation.</param>
    /// <returns>The state of the sign-in.</returns>
    public async Task<SignInPoll> PollAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var f = _flow;
            if (f is null)
            {
                return new SignInPoll("none");
            }

            var now = _now();
            if (now >= f.ExpiresAt)
            {
                _flow = null;
                return new SignInPoll("expired");
            }

            if (now < f.NextPoll)
            {
                return new SignInPoll("pending", f.Interval);
            }

            int status;
            JsonDocument doc;
            try
            {
                (status, doc) = await PostFormAsync(_cfg.Endpoints.OauthBase + "/token", new Dictionary<string, string> { ["grant_type"] = DeviceGrant, ["device_code"] = f.DeviceCode, ["client_id"] = ClientId }, ct).ConfigureAwait(false);
            }
            catch (OtSignInException e)
            {
                f.NextPoll = now.AddSeconds(f.Interval);
                return new SignInPoll("pending", f.Interval, Error: e.Code); // transient: keep the flow
            }

            using (doc)
            {
                f.NextPoll = now.AddSeconds(f.Interval);
                if (status == 200)
                {
                    _flow = null; // the device code is single use
                    return await CompleteAsync(doc.RootElement, ct).ConfigureAwait(false);
                }

                var err = doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("error", out var e) && e.ValueKind == JsonValueKind.String ? e.GetString() : null;
                switch (err)
                {
                    case "authorization_pending":
                        return new SignInPoll("pending", f.Interval);
                    case "slow_down":
                        f.Interval = Math.Min(f.Interval + 5, 60);
                        f.NextPoll = now.AddSeconds(f.Interval);
                        return new SignInPoll("pending", f.Interval);
                    case "access_denied":
                        _flow = null;
                        return new SignInPoll("denied");
                    case "expired_token":
                        _flow = null;
                        return new SignInPoll("expired");
                    default:
                        _flow = null;
                        return new SignInPoll("error", Error: err ?? "token_refused");
                }
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Gets the current state.</summary>
    /// <returns>Linked account (if any) and the pending code (if any).</returns>
    public SignInStatus Status()
    {
        var a = _cfg.Account;
        var f = _flow;
        return new SignInStatus(a is not null, a?.Email, f is not null && _now() < f.ExpiresAt ? f.Start : null);
    }

    /// <summary>Forgets the linked account locally. The relay is not contacted: it keeps the link until the server is removed in the dashboard.</summary>
    public void SignOut()
    {
        _flow = null;
        _cfg.SetAccount(null);
    }

    private async Task<SignInPoll> CompleteAsync(JsonElement tokenResponse, CancellationToken ct)
    {
        var ep = _cfg.Endpoints;
        var token = tokenResponse.ValueKind == JsonValueKind.Object && tokenResponse.TryGetProperty("access_token", out var t) && t.ValueKind == JsonValueKind.String ? t.GetString() : null;
        if (string.IsNullOrEmpty(token))
        {
            return new SignInPoll("error", Error: "no_access_token");
        }

        OtToken verified;
        try
        {
            verified = await _verifier.VerifyAsync(token, ep.JwksUrl, ep.Issuer, "statocyst", "JWT", ct).ConfigureAwait(false);
        }
        catch (OtJwtException e)
        {
            return new SignInPoll("error", Error: "token_invalid_" + e.Reason);
        }

        var sub = verified.Str("sub");
        if (string.IsNullOrEmpty(sub) || sub.Length > 128)
        {
            return new SignInPoll("error", Error: "token_invalid_sub");
        }

        var email = verified.Str("email") ?? string.Empty;
        if (email.Length > 254)
        {
            email = string.Empty;
        }

        try
        {
            var r = await _claim(token, ct).ConfigureAwait(false);
            if (!r.AccountLinked)
            {
                return new SignInPoll("error", Error: "claim_failed");
            }
        }
        catch (ConnectorHttpException e)
        {
            return new SignInPoll("error", Error: e.Error ?? (e.Status == 0 ? "relay_unreachable" : "claim_failed"));
        }
        catch (InvalidOperationException)
        {
            return new SignInPoll("error", Error: "not_registered");
        }

        _cfg.SetAccount(new OtAccount(sub, ep.Issuer, ep.JwksUrl, email));
        return new SignInPoll("linked", Email: email);
    }

    private async Task<(int Status, JsonDocument Doc)> PostFormAsync(string url, Dictionary<string, string> form, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, url) { Content = new FormUrlEncodedContent(form) };
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(20));
        try
        {
            using var res = await _http.SendAsync(req, cts.Token).ConfigureAwait(false);
            var text = await res.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
            if (text.Length > 65536)
            {
                throw new OtSignInException("response_too_large");
            }

            try
            {
                return ((int)res.StatusCode, JsonDocument.Parse(text));
            }
            catch (JsonException)
            {
                throw new OtSignInException("bad_response");
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
        {
            throw new OtSignInException("ot_unreachable");
        }
    }

    private static bool SameHost(string url, string baseUrl) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && Uri.TryCreate(baseUrl, UriKind.Absolute, out var b)
        && (u.Scheme == Uri.UriSchemeHttps || (u.Scheme == Uri.UriSchemeHttp && UrlRules.IsDevHost(u.Host)))
        && string.Equals(u.Host, b.Host, StringComparison.OrdinalIgnoreCase);

    private sealed class Flow
    {
        public Flow(string deviceCode, SignInStart start, DateTimeOffset expiresAt, DateTimeOffset nextPoll, int interval)
        {
            DeviceCode = deviceCode;
            Start = start;
            ExpiresAt = expiresAt;
            NextPoll = nextPoll;
            Interval = interval;
        }

        public string DeviceCode { get; }

        public SignInStart Start { get; }

        public DateTimeOffset ExpiresAt { get; }

        public DateTimeOffset NextPoll { get; set; }

        public int Interval { get; set; }
    }
}
