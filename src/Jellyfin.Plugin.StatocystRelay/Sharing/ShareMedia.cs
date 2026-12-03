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
    /// <summary>
    /// Gets the audio for an item, starting the transcode if needed, without waiting for it to finish: either the complete cached file,
    /// or a file that is still growing (fragmented MP4) once its first bytes exist. Null when the item is gone or not audio.
    /// </summary>
    /// <param name="itemId">Item id (32 hex).</param>
    /// <param name="ct">Cancellation of this waiter (the transcode itself carries on).</param>
    /// <returns>The audio source; dispose it when the reader is done.</returns>
    Task<ShareAudio?> OpenAudioAsync(string itemId, CancellationToken ct);

    /// <summary>Gets a value indicating whether the complete, seekable cache file exists for the item.</summary>
    /// <param name="itemId">Item id.</param>
    /// <returns>True when ranges can be served.</returns>
    bool IsCached(string itemId);

    /// <summary>Starts the transcode in the background without waiting for it.</summary>
    /// <param name="itemId">Item id.</param>
    void Prefetch(string itemId);

    /// <summary>Gets a small JPEG of the cover art, or null.</summary>
    /// <param name="itemId">Item id.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>JPEG bytes.</returns>
    Task<byte[]?> GetArtAsync(string itemId, CancellationToken ct);
}

/// <summary>An audio file for a share: complete (<see cref="Completion"/> null) or still being written.</summary>
public sealed class ShareAudio : IDisposable
{
    private readonly IDisposable? _lease;

    /// <summary>Initializes a new instance of the <see cref="ShareAudio"/> class.</summary>
    /// <param name="path">File path.</param>
    /// <param name="completion">Null for a complete file; otherwise completes (true = finished and the file is whole) when the writer ends.</param>
    /// <param name="lease">Released on dispose; tells the producer that a reader is gone.</param>
    public ShareAudio(string path, Task<bool>? completion, IDisposable? lease = null)
    {
        Path = path;
        Completion = completion;
        _lease = lease;
    }

    /// <summary>Gets the file path.</summary>
    public string Path { get; }

    /// <summary>Gets the writer's completion, or null when the file is complete and seekable.</summary>
    public Task<bool>? Completion { get; }

    /// <inheritdoc />
    public void Dispose() => _lease?.Dispose();
}

/// <summary>Reads a file that another process is still appending to.</summary>
public static class GrowingFile
{
    /// <summary>
    /// Copies the file to <paramref name="dst"/> as it grows and returns when the writer has finished and everything was read.
    /// A byte range cannot be served from such a file because its final length is unknown, so callers answer 200 without Content-Length.
    /// </summary>
    /// <param name="fs">Open file (shared read/write/delete).</param>
    /// <param name="completion">Writer completion; true when the file is whole.</param>
    /// <param name="dst">Destination.</param>
    /// <param name="poll">How long to wait for more data between reads.</param>
    /// <param name="ct">Cancellation (the client went away).</param>
    /// <returns>True when the writer finished successfully and every byte was copied.</returns>
    public static async Task<bool> TailAsync(FileStream fs, Task<bool> completion, Stream dst, TimeSpan poll, CancellationToken ct)
    {
        var buf = new byte[64 * 1024];
        while (true)
        {
            // order matters: note completion first, then read, so a read that sees EOF after completion has seen the final bytes
            bool done = completion.IsCompleted;
            int n = await fs.ReadAsync(buf, ct).ConfigureAwait(false);
            if (n > 0)
            {
                await dst.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
                continue;
            }

            if (done)
            {
                return await completion.ConfigureAwait(false);
            }

            await Task.WhenAny(completion, Task.Delay(poll, ct)).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
        }
    }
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

    /// <summary>Resolves the Jellyfin user a token belongs to.</summary>
    /// <param name="embyToken">The caller's Jellyfin token.</param>
    /// <param name="ct">Cancellation.</param>
    /// <returns>The user id, or null when the token is invalid.</returns>
    Task<string?> GetUserIdAsync(string embyToken, CancellationToken ct);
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
        var userId = await GetUserIdAsync(embyToken, ct).ConfigureAwait(false);
        if (userId is null)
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

    /// <inheritdoc />
    public async Task<string?> GetUserIdAsync(string embyToken, CancellationToken ct)
    {
        using var me = await SendAsync(_baseUrl().TrimEnd('/') + "/Users/Me", embyToken, ct).ConfigureAwait(false);
        if (!me.IsSuccessStatusCode)
        {
            _log?.LogWarning("Share access check: /Users/Me returned {Status}", (int)me.StatusCode);
            return null;
        }

        using var doc = JsonDocument.Parse(await me.Content.ReadAsStringAsync(ct).ConfigureAwait(false));
        var userId = doc.RootElement.TryGetProperty("Id", out var id) ? id.GetString() ?? string.Empty : string.Empty;
        return userId.Length == 0 ? null : userId;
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
/// <para>
/// Playback starts before the transcode ends. One ffmpeg process per item (so per share) writes two outputs from the same decode:
/// a fragmented MP4 (about one second per fragment) that can be played while it grows, and the faststart MP4 that becomes the cache.
/// While the cache is incomplete the stream is served from the growing fragmented file as a plain 200 without Content-Length and with
/// <c>Accept-Ranges: none</c>: its final size is unknown, and a guessed size would break players. Once the cache exists every request
/// gets proper 206 ranges, and the player page swaps to it (see player.js). At most two ffmpeg processes run at once; a transcode with
/// no reader for <see cref="IdleKill"/> is killed, and every transcode has a hard time limit.
/// </para>
/// </summary>
public sealed class JellyfinShareMedia : IShareMedia
{
    private const int ArtWidth = 512;
    private static readonly TimeSpan CacheTtl = TimeSpan.FromDays(2);
    private static readonly TimeSpan TranscodeLimit = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan IdleKill = TimeSpan.FromSeconds(60);

    private readonly ILibraryManager _library;
    private readonly IMediaEncoder _encoder;
    private readonly string _dir;
    private readonly ILogger _log;
    private readonly ConcurrentDictionary<string, TranscodeJob> _jobs = new();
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
    public void Prefetch(string itemId)
    {
        if (Guid.TryParseExact(itemId, "N", out var guid) && !File.Exists(FinalPath(itemId)))
        {
            GetOrStart(guid, itemId);
        }
    }

    /// <inheritdoc />
    public bool IsCached(string itemId) => Guid.TryParseExact(itemId, "N", out _) && File.Exists(FinalPath(itemId));

    /// <inheritdoc />
    public async Task<ShareAudio?> OpenAudioAsync(string itemId, CancellationToken ct)
    {
        if (!Guid.TryParseExact(itemId, "N", out var guid))
        {
            return null;
        }

        var final = FinalPath(itemId);
        if (File.Exists(final))
        {
            return new ShareAudio(final, null);
        }

        var job = GetOrStart(guid, itemId);
        var lease = job.Attach();
        try
        {
            // wait for the first bytes of the growing file (or the end of the job)
            while (true)
            {
                if (File.Exists(final))
                {
                    lease.Dispose();
                    return new ShareAudio(final, null);
                }

                if (job.Done.IsCompleted)
                {
                    lease.Dispose();
                    return null; // failed, and no cache file appeared
                }

                if (job.HasData())
                {
                    return new ShareAudio(job.LivePath, job.Done, lease);
                }

                await Task.WhenAny(job.Done, Task.Delay(50, ct)).ConfigureAwait(false);
                ct.ThrowIfCancellationRequested();
            }
        }
        catch
        {
            lease.Dispose();
            throw;
        }
    }

    private string FinalPath(string itemId) => Path.Combine(_dir, itemId + ".m4a");

    private TranscodeJob GetOrStart(Guid guid, string itemId)
    {
        var job = _jobs.GetOrAdd(itemId, _ => new TranscodeJob(FinalPath(itemId)));
        job.EnsureStarted(() => TranscodeAsync(guid, itemId, job));
        return job;
    }

    /// <summary>One running transcode: its output files, readers and completion.</summary>
    private sealed class TranscodeJob
    {
        private readonly object _gate = new();
        private readonly TaskCompletionSource<bool> _done = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private bool _started;
        private int _readers;
        private long _lastActivity = Environment.TickCount64;

        public TranscodeJob(string final)
        {
            LivePath = final + ".live.part.m4a";
            PartPath = final + ".part.m4a";
        }

        public string LivePath { get; }

        public string PartPath { get; }

        public Task<bool> Done => _done.Task;

        public bool Idle(TimeSpan grace)
        {
            lock (_gate)
            {
                return _readers == 0 && Environment.TickCount64 - _lastActivity > grace.TotalMilliseconds;
            }
        }

        public bool HasData()
        {
            try
            {
                return new FileInfo(LivePath) is { Exists: true, Length: > 0 };
            }
            catch (IOException)
            {
                return false;
            }
        }

        public IDisposable Attach()
        {
            lock (_gate)
            {
                _readers++;
                _lastActivity = Environment.TickCount64;
            }

            return new Lease(this);
        }

        public void EnsureStarted(Func<Task<bool>> run)
        {
            lock (_gate)
            {
                if (_started)
                {
                    return;
                }

                _started = true;
            }

            _ = Task.Run(async () =>
            {
                bool ok = false;
                try
                {
                    ok = await run().ConfigureAwait(false);
                }
                catch (Exception)
                {
                }
                finally
                {
                    _done.TrySetResult(ok);
                }
            });
        }

        private void Detach()
        {
            lock (_gate)
            {
                _readers--;
                _lastActivity = Environment.TickCount64;
            }
        }

        private sealed class Lease : IDisposable
        {
            private TranscodeJob? _job;

            public Lease(TranscodeJob job) => _job = job;

            public void Dispose() => Interlocked.Exchange(ref _job, null)?.Detach();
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

    private async Task<bool> TranscodeAsync(Guid guid, string itemId, TranscodeJob job)
    {
        try
        {
            var item = _library.GetItemById(guid);
            var src = item?.Path;
            if (item is null || item is not MediaBrowser.Controller.Entities.Audio.Audio || string.IsNullOrEmpty(src) || !File.Exists(src))
            {
                return false;
            }

            var final = FinalPath(itemId);
            await _slots.WaitAsync().ConfigureAwait(false);
            try
            {
                if (File.Exists(final))
                {
                    return true;
                }

                // Two outputs from one decode: the fragmented file is playable while it grows, the faststart file is the cache.
                var args = new List<string> { "-nostdin", "-v", "error", "-y", "-i", src, "-vn", "-sn", "-dn", "-map_metadata", "-1" };
                args.AddRange(new[] { "-map", "0:a:0", "-c:a", "aac", "-b:a", "192k", "-f", "mp4", "-movflags", "frag_keyframe+empty_moov+default_base_moof", "-frag_duration", "1000000", job.LivePath });
                args.AddRange(new[] { "-map", "0:a:0", "-c:a", "aac", "-b:a", "192k", "-f", "mp4", "-movflags", "+faststart", job.PartPath });
                var ok = await RunFfmpegAsync(args.ToArray(), TranscodeLimit, job).ConfigureAwait(false);
                if (!ok || !File.Exists(job.PartPath))
                {
                    TryDelete(job.PartPath);
                    return false;
                }

                File.Move(job.PartPath, final, overwrite: true);
                return true;
            }
            finally
            {
                _slots.Release();
                _jobs.TryRemove(itemId, out _);
                if (!File.Exists(final))
                {
                    TryDelete(job.PartPath);
                }

                // readers that already hold the live file keep reading it (the handle survives the delete)
                TryDelete(job.LivePath);
            }
        }
        catch (Exception ex)
        {
            _log.LogWarning("share transcode failed: {Msg}", ex.Message);
            return false;
        }
    }

    private async Task<bool> RunFfmpegAsync(string[] args, TimeSpan timeout, TranscodeJob? job = null)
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
            // a transcode nobody is reading (and nobody asked for) any more is stopped
            using var watch = job is null ? null : new Timer(_ =>
            {
                if (job.Idle(IdleKill))
                {
                    _log.LogInformation("share ffmpeg stopped: no reader");
                    try
                    {
                        cts.Cancel();
                    }
                    catch (ObjectDisposedException)
                    {
                    }
                }
            }, null, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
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

                _log.LogWarning("share ffmpeg stopped (timeout or no reader)");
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
