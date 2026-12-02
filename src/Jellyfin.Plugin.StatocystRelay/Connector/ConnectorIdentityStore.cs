using System.Text.Json;

namespace Jellyfin.Plugin.StatocystRelay.Connector;

/// <summary>What the control plane gave us at registration. The token is a secret: this record is never logged or serialised to the UI.</summary>
public sealed record ConnectorIdentity
{
    public string ConnectorId { get; init; } = string.Empty;

    public string TunnelId { get; init; } = string.Empty;

    public string Token { get; init; } = string.Empty;

    public string? LinkCode { get; init; }

    public DateTimeOffset? LinkCodeExpiresAt { get; init; }

    /// <inheritdoc />
    public override string ToString() => $"ConnectorIdentity({ConnectorId}, {TunnelId}, token=<hidden>)";
}

/// <summary>Persists the identity as <c>connector.json</c>, created with mode 0600 (never wider, not even briefly).</summary>
public sealed class ConnectorIdentityStore
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    private readonly string _path;

    /// <summary>Initializes a new instance of the <see cref="ConnectorIdentityStore"/> class.</summary>
    /// <param name="dir">Plugin data directory.</param>
    public ConnectorIdentityStore(string dir)
    {
        Directory.CreateDirectory(dir);
        _path = Path.Combine(dir, "connector.json");
    }

    /// <summary>Gets the file path.</summary>
    public string FilePath => _path;

    /// <summary>Loads the identity, or null if absent or unreadable.</summary>
    /// <returns>The identity.</returns>
    public ConnectorIdentity? Load()
    {
        try
        {
            if (!File.Exists(_path))
            {
                return null;
            }

            var id = JsonSerializer.Deserialize<ConnectorIdentity>(File.ReadAllText(_path), Json);
            return id is { Token.Length: > 0, ConnectorId.Length: > 0 } ? id : null;
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Writes the identity atomically (temp file with 0600, then rename).</summary>
    /// <param name="id">The identity.</param>
    public void Save(ConnectorIdentity id)
    {
        var tmp = _path + ".tmp";
        var opts = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            opts.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        using (var fs = new FileStream(tmp, opts))
        {
            JsonSerializer.Serialize(fs, id, Json);
        }

        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite); // also when the temp file pre-existed
        }

        File.Move(tmp, _path, overwrite: true);
    }

    /// <summary>Deletes the stored identity.</summary>
    public void Clear()
    {
        try
        {
            File.Delete(_path);
        }
        catch (IOException)
        {
        }
    }
}
