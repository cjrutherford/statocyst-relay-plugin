using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using MediaBrowser.Controller.Entities;
using MediaBrowser.Controller.Library;
using MediaBrowser.Controller.MediaEncoding;
using MediaBrowser.Model.Entities;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.StatocystRelay.Sharing;

/// <summary>What the share handler needs from the media server: the transcoded audio and cover art of one item.</summary>
public interface IShareMedia
{
    /// <summary>Gets (creating it if needed) a seekable AAC/MP4 file for the item. Null when the item is gone or not audio.</summary>
    /// <param name="itemId">Item id (32 hex).</param>
    /// <param name="ct">Cancellation of this waiter (the transcode itself carries on).</param>
    /// <returns>Path of a complete file.</returns>
    Task<string?> GetAudioAsync(string itemId, CancellationToken ct);

    /// <summary>Starts the transcode in the background without waiting for it.</summary>
    /// <param name="itemId">Item id.</param>
    void Prefetch(string itemId);

    /// <summary>Gets a small JPEG of the cover art, or null.</summary>
    /// <param name="itemId">Item id.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>JPEG bytes.</returns>
    Task<byte[]?> GetArtAsync(string itemId, CancellationToken ct);
}

/// <summary>Result of checking that a Jellyfin user may see an item.</summary>
/// <param name="UserId">Jellyfin user id.</param>
/// <param name="Title">Track title.</param>
/// <param name="Artist">Artist.</param>
public sealed record ShareAuthResult(string UserId, string Title, string? Artist);

/// <summary>Verifies a caller's Jellyfin token and that the user may access an audio item.</summary>
public interface IShareAuthorizer
{
    /// <summary>Checks the token and the item.</summary>
    /// <param name="embyToken">The caller's X-Emby-Token.</param>
    /// <param name="itemId">Item id (32 hex).</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>The user and track data, or null when the token is invalid or the item is not an accessible audio item.</returns>
    Task<ShareAuthResult?> AuthorizeAsync(string embyToken, string itemId, CancellationToken ct);
}

/// <summary>
/// Authorizes through Jellyfin itself: with the caller's own token, <c>/Items?ids=</c> returns the item only if that user may see it.
/// No credential of the plugin's own is involved.
/// </summary>
public sealed class JellyfinShareAuthorizer : IShareAuthorizer
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(15) };
    private readonly Func<string> _baseUrl;

    /// <summary>Initializes a new instance of the <see cref="JellyfinShareAuthorizer"/> class.</summary>
    /// <param name="baseUrl">Jellyfin's local URL (with base path, no trailing slash).</param>
    public JellyfinShareAuthorizer(Func<string> baseUrl, Microsoft.Extensions.Logging.ILogger? log = null)
    {
        _baseUrl = baseUrl;
        _log = log;
    }

    private readonly Microsoft.Extensions.Logging.ILogger? _log;

    /// <inheritdoc />
    public async Task<ShareAuthResult?> AuthorizeAsync(string embyToken, string itemId, CancellationToken ct)
    {
        var baseUrl = _baseUrl().TrimEnd('/');
        using var me = await SendAsync(baseUrl + "/Users/Me", embyToken, ct).ConfigureAwait(false);
        if (!me.IsSuccessStatusCode)
        {
            _log?.LogWarning("Share access check: /Users/Me returned {Status}", (int)me.StatusCode);
            return null;
        }

        string userId;
        using (var doc = JsonDocument.Parse(await me.Content.ReadAsStringAsync(ct).ConfigureAwait(false)))
        {
            userId = doc.RootElement.TryGetProperty("Id", out var id) ? id.GetString() ?? string.Empty : string.Empty;
        }

        if (userId.Length == 0)
        {
            return null;
        }

        using var items = await SendAsync($"{baseUrl}/Items?ids={Uri.EscapeDataString(itemId)}&userId={Uri.EscapeDataString(userId)}&Recursive=true", embyToken, ct).ConfigureAwait(false);
        if (!items.IsSuccessStatusCode)
        {
            _log?.LogWarning("Share access check: /Items returned {Status}", (int)items.StatusCode);
            return null;
        }

        using var d = JsonDocument.Parse(await items.Content.ReadAsStringAsync(ct).ConfigureAwait(false));
        if (!d.RootElement.TryGetProperty("Items", out var arr) || arr.ValueKind != JsonValueKind.Array || arr.GetArrayLength() != 1)
        {
            return null;
        }

        var it = arr[0];
        if (!it.TryGetProperty("Type", out var type) || type.GetString() != "Audio")
        {
            return null;
        }

        var title = it.TryGetProperty("Name", out var n) ? n.GetString() ?? string.Empty : string.Empty;
        string? artist = null;
        if (it.TryGetProperty("Artists", out var a) && a.ValueKind == JsonValueKind.Array && a.GetArrayLength() > 0)
        {
            artist = string.Join(", ", a.EnumerateArray().Select(x => x.GetString()).Where(x => !string.IsNullOrEmpty(x)));
        }

        artist ??= it.TryGetProperty("AlbumArtist", out var aa) ? aa.GetString() : null;
        return new ShareAuthResult(userId, title.Length == 0 ? "Untitled" : title, string.IsNullOrEmpty(artist) ? null : artist);
    }

    private static Task<HttpResponseMessage> SendAsync(string url, string token, CancellationToken ct)
    {
        var req = new HttpRequestMessage(HttpMethod.Get, url);
        // the Authorization scheme works on every Jellyfin version; the legacy X-Emby-Token header is not honoured on 12.x
        req.Headers.TryAddWithoutValidation("Authorization", "MediaBrowser Client=\"StatocystRelay\", Device=\"relay\", DeviceId=\"statocyst-relay\", Version=\"1\", Token=\"" + token.Replace("\"", string.Empty) + "\"");
        return Http.SendAsync(req, ct);
    }
}

/// <summary>
/// Produces the shared audio with Jellyfin's own ffmpeg: one complete 192 kbps AAC .m4a per item (faststart, so browsers can seek),
/// cached on disk. Running ffmpeg directly means no loopback request to Jellyfin and no API key owned by the plugin; the access check
/// already happened when the share was created.
/// </summary>
public sealed class JellyfinShareMedia : IShareMedia
{
    private const int ArtWidth = 512;
    private static readonly TimeSpan CacheTtl = TimeSpan.FromDays(2);

    private readonly ILibraryManager _library;
    private readonly IMediaEncoder _encoder;
    private readonly string _dir;
    private readonly ILogger _log;
    private readonly ConcurrentDictionary<string, Lazy<Task<string?>>> _jobs = new();
    private readonly ConcurrentDictionary<string, byte> _noArt = new();
    private readonly SemaphoreSlim _slots = new(2, 2);

    /// <summary>Initializes a new instance of the <see cref="JellyfinShareMedia"/> class.</summary>
    /// <param name="library">Library manager.</param>
    /// <param name="encoder">Media encoder (locates ffmpeg).</param>
    /// <param name="dir">Plugin data directory.</param>
    /// <param name="log">Logger.</param>
    public JellyfinShareMedia(ILibraryManager library, IMediaEncoder encoder, string dir, ILogger log)
    {
        _library = library;
        _encoder = encoder;
        _dir = Path.Combine(dir, "share-cache");
        _log = log;
        Directory.CreateDirectory(_dir);
        PruneCache();
    }

    /// <inheritdoc />
    public void Prefetch(string itemId) => _ = GetAudioAsync(itemId, CancellationToken.None);

    /// <inheritdoc />
    public async Task<string?> GetAudioAsync(string itemId, CancellationToken ct)
    {
        if (!Guid.TryParseExact(itemId, "N", out var guid))
        {
            return null;
        }

        var final = Path.Combine(_dir, itemId + ".m4a");
        if (File.Exists(final))
        {
            return final;
        }

        var job = _jobs.GetOrAdd(itemId, _ => new Lazy<Task<string?>>(() => Task.Run(() => TranscodeAsync(guid, itemId, final))));
        try
        {
            return await job.Value.WaitAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            if (job.Value.IsCompleted)
            {
                _jobs.TryRemove(itemId, out _);
            }
        }
    }

    /// <inheritdoc />
    public async Task<byte[]?> GetArtAsync(string itemId, CancellationToken ct)
    {
        if (!Guid.TryParseExact(itemId, "N", out var guid) || _noArt.ContainsKey(itemId))
        {
            return null;
        }

        var cached = Path.Combine(_dir, itemId + ".jpg");
        if (File.Exists(cached))
        {
            return await File.ReadAllBytesAsync(cached, ct).ConfigureAwait(false);
        }

        var item = _library.GetItemById(guid);
        if (item is null)
        {
            return null;
        }

        string? src = null;
        foreach (var it in new BaseItem?[] { item, item.GetParent() })
        {
            var p = it?.GetImagePath(ImageType.Primary, 0);
            if (!string.IsNullOrEmpty(p) && File.Exists(p))
            {
                src = p;
                break;
            }
        }

        src ??= item.Path; // embedded picture
        if (string.IsNullOrEmpty(src) || !File.Exists(src))
        {
            _noArt[itemId] = 1;
            return null;
        }

        var tmp = cached + ".part.jpg";
        var ok = await RunFfmpegAsync(new[] { "-nostdin", "-v", "error", "-y", "-i", src, "-map", "0:v:0", "-an", "-frames:v", "1", "-vf", $"scale='min({ArtWidth},iw)':-2", "-q:v", "4", tmp }, TimeSpan.FromSeconds(60)).ConfigureAwait(false);
        if (!ok || !File.Exists(tmp))
        {
            TryDelete(tmp);
            _noArt[itemId] = 1;
            return null;
        }

        File.Move(tmp, cached, overwrite: true);
        return await File.ReadAllBytesAsync(cached, ct).ConfigureAwait(false);
    }

    private async Task<string?> TranscodeAsync(Guid guid, string itemId, string final)
    {
        var item = _library.GetItemById(guid);
        var src = item?.Path;
        if (item is null || item is not MediaBrowser.Controller.Entities.Audio.Audio || string.IsNullOrEmpty(src) || !File.Exists(src))
        {
            return null;
        }

        await _slots.WaitAsync().ConfigureAwait(false);
        try
        {
            if (File.Exists(final))
            {
                return final;
            }

            var tmp = final + ".part.m4a";
            var ok = await RunFfmpegAsync(new[] { "-nostdin", "-v", "error", "-y", "-i", src, "-map", "0:a:0", "-vn", "-sn", "-dn", "-map_metadata", "-1", "-c:a", "aac", "-b:a", "192k", "-movflags", "+faststart", "-f", "mp4", tmp }, TimeSpan.FromMinutes(15)).ConfigureAwait(false);
            if (!ok || !File.Exists(tmp))
            {
                TryDelete(tmp);
                return null;
            }

            File.Move(tmp, final, overwrite: true);
            return final;
        }
        finally
        {
            _slots.Release();
        }
    }

    private async Task<bool> RunFfmpegAsync(string[] args, TimeSpan timeout)
    {
        var exe = string.IsNullOrEmpty(_encoder.EncoderPath) ? "ffmpeg" : _encoder.EncoderPath;
        var psi = new ProcessStartInfo(exe) { RedirectStandardError = true, RedirectStandardOutput = true, UseShellExecute = false };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        try
        {
            using var p = Process.Start(psi);
            if (p is null)
            {
                return false;
            }

            using var cts = new CancellationTokenSource(timeout);
            var err = p.StandardError.ReadToEndAsync();
            _ = p.StandardOutput.ReadToEndAsync();
            try
            {
                await p.WaitForExitAsync(cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                try
                {
                    p.Kill(true);
                }
                catch (Exception)
                {
                }

                _log.LogWarning("share ffmpeg timed out");
                return false;
            }

            if (p.ExitCode != 0)
            {
                var text = await err.ConfigureAwait(false);
                _log.LogWarning("share ffmpeg failed ({Code}): {Err}", p.ExitCode, text.Length > 300 ? text[..300] : text);
            }

            return p.ExitCode == 0;
        }
        catch (Exception ex)
        {
            _log.LogWarning("share ffmpeg could not run: {Msg}", ex.Message);
            return false;
        }
    }

    private void PruneCache()
    {
        try
        {
            foreach (var f in new DirectoryInfo(_dir).GetFiles())
            {
                if (DateTime.UtcNow - f.LastWriteTimeUtc > CacheTtl || f.Name.Contains(".part.", StringComparison.Ordinal))
                {
                    f.Delete();
                }
            }
        }
        catch (Exception)
        {
        }
    }

    private static void TryDelete(string p)
    {
        try
        {
            File.Delete(p);
        }
        catch (Exception)
        {
        }
    }
}
