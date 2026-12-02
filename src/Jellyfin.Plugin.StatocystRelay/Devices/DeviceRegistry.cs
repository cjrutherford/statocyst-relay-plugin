using System.Text.Json;

namespace Jellyfin.Plugin.StatocystRelay.Devices;

/// <summary>A paired device.</summary>
public sealed class DeviceRecord
{
    /// <summary>Gets or sets the device id (certificate CN).</summary>
    public string Id { get; set; } = string.Empty;

    /// <summary>Gets or sets the user-visible name sent by the app.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Gets or sets the SHA-256 of the device public key SPKI, lower-case hex.</summary>
    public string SpkiSha256 { get; set; } = string.Empty;

    /// <summary>Gets or sets when the device paired.</summary>
    public DateTimeOffset PairedAt { get; set; }

    /// <summary>Gets or sets when the device last connected.</summary>
    public DateTimeOffset? LastSeen { get; set; }

    /// <summary>Gets or sets the issued certificate's serial (hex).</summary>
    public string CertSerial { get; set; } = string.Empty;

    /// <summary>Gets or sets the issued certificate's expiry.</summary>
    public DateTimeOffset CertNotAfter { get; set; }
}

/// <summary>A revoked device kept so its certificate can never be accepted again.</summary>
public sealed class RevokedRecord
{
    /// <summary>Gets or sets the device id.</summary>
    public string Id { get; set; } = string.Empty;

    /// <summary>Gets or sets the SPKI hash.</summary>
    public string SpkiSha256 { get; set; } = string.Empty;

    /// <summary>Gets or sets the revocation time.</summary>
    public DateTimeOffset RevokedAt { get; set; }
}

/// <summary>Persisted device list, revocation list and the set of live connections per device.</summary>
public sealed class DeviceRegistry
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    private readonly object _gate = new();
    private readonly string? _path;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Dictionary<string, List<CancellationTokenSource>> _live = new();
    private State _state = new();
    private DateTimeOffset _lastSave = DateTimeOffset.MinValue;

    private DeviceRegistry(string? path, Func<DateTimeOffset> clock)
    {
        _path = path;
        _clock = clock;
    }

    /// <summary>Opens the registry stored in <paramref name="dir"/>.</summary>
    /// <param name="dir">Plugin data directory (null = in memory, tests).</param>
    /// <param name="clock">Clock.</param>
    /// <returns>The registry.</returns>
    public static DeviceRegistry Open(string? dir, Func<DateTimeOffset>? clock = null)
    {
        if (dir is not null)
        {
            Directory.CreateDirectory(dir);
        }

        var reg = new DeviceRegistry(dir is null ? null : Path.Combine(dir, "devices.json"), clock ?? (() => DateTimeOffset.UtcNow));
        if (reg._path is not null && File.Exists(reg._path))
        {
            reg._state = JsonSerializer.Deserialize<State>(File.ReadAllText(reg._path)) ?? new State();
        }

        return reg;
    }

    /// <summary>Lists active devices.</summary>
    /// <returns>Snapshot.</returns>
    public IReadOnlyList<DeviceRecord> List()
    {
        lock (_gate)
        {
            return _state.Devices.Select(Clone).ToList();
        }
    }

    /// <summary>Gets how many connections from a device are currently open.</summary>
    /// <param name="id">Device id.</param>
    /// <returns>Count.</returns>
    public int LiveConnections(string id)
    {
        lock (_gate)
        {
            return _live.TryGetValue(id, out var l) ? l.Count : 0;
        }
    }

    /// <summary>Adds a newly paired device.</summary>
    /// <param name="d">Record.</param>
    public void Add(DeviceRecord d)
    {
        lock (_gate)
        {
            _state.Devices.Add(Clone(d));
            Save();
        }
    }

    /// <summary>Finds the active (paired, not revoked) device for a certificate's key hash.</summary>
    /// <param name="spkiSha256">Lower-case hex SPKI hash.</param>
    /// <returns>The device, or null.</returns>
    public DeviceRecord? FindActive(string spkiSha256)
    {
        lock (_gate)
        {
            if (_state.Revoked.Any(r => r.SpkiSha256 == spkiSha256))
            {
                return null;
            }

            var d = _state.Devices.FirstOrDefault(x => x.SpkiSha256 == spkiSha256);
            return d is null ? null : Clone(d);
        }
    }

    /// <summary>Gets whether a key hash was revoked.</summary>
    /// <param name="spkiSha256">Lower-case hex SPKI hash.</param>
    /// <returns>True if revoked.</returns>
    public bool IsRevoked(string spkiSha256)
    {
        lock (_gate)
        {
            return _state.Revoked.Any(r => r.SpkiSha256 == spkiSha256);
        }
    }

    /// <summary>Revokes a device immediately: removes it, remembers its key, and cancels its live connections.</summary>
    /// <param name="id">Device id.</param>
    /// <returns>False if no such device.</returns>
    public bool Revoke(string id)
    {
        List<CancellationTokenSource> toCancel;
        lock (_gate)
        {
            var d = _state.Devices.FirstOrDefault(x => x.Id == id);
            if (d is null)
            {
                return false;
            }

            _state.Devices.Remove(d);
            _state.Revoked.Add(new RevokedRecord { Id = d.Id, SpkiSha256 = d.SpkiSha256, RevokedAt = _clock() });
            Save();
            toCancel = _live.TryGetValue(id, out var l) ? l.ToList() : new List<CancellationTokenSource>();
        }

        foreach (var c in toCancel)
        {
            try
            {
                c.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }

        return true;
    }

    /// <summary>Records activity for a device (persisted at most once a minute).</summary>
    /// <param name="id">Device id.</param>
    public void Touch(string id)
    {
        lock (_gate)
        {
            var d = _state.Devices.FirstOrDefault(x => x.Id == id);
            if (d is null)
            {
                return;
            }

            d.LastSeen = _clock();
            if (_clock() - _lastSave > TimeSpan.FromMinutes(1))
            {
                Save();
            }
        }
    }

    /// <summary>Registers a live connection so revocation can cancel it. Dispose to unregister.</summary>
    /// <param name="id">Device id.</param>
    /// <param name="cts">Source cancelled on revocation.</param>
    /// <returns>Registration handle.</returns>
    public IDisposable Register(string id, CancellationTokenSource cts)
    {
        lock (_gate)
        {
            if (!_live.TryGetValue(id, out var l))
            {
                _live[id] = l = new List<CancellationTokenSource>();
            }

            l.Add(cts);
        }

        return new Reg(this, id, cts);
    }

    private static DeviceRecord Clone(DeviceRecord d) => new()
    {
        Id = d.Id,
        Name = d.Name,
        SpkiSha256 = d.SpkiSha256,
        PairedAt = d.PairedAt,
        LastSeen = d.LastSeen,
        CertSerial = d.CertSerial,
        CertNotAfter = d.CertNotAfter,
    };

    private void Save()
    {
        _lastSave = _clock();
        if (_path is null)
        {
            return;
        }

        var tmp = _path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_state, Json));
        File.Move(tmp, _path, overwrite: true);
    }

    private sealed class State
    {
        public List<DeviceRecord> Devices { get; set; } = new();

        public List<RevokedRecord> Revoked { get; set; } = new();
    }

    private sealed class Reg : IDisposable
    {
        private readonly DeviceRegistry _r;
        private readonly string _id;
        private readonly CancellationTokenSource _cts;

        public Reg(DeviceRegistry r, string id, CancellationTokenSource cts)
        {
            _r = r;
            _id = id;
            _cts = cts;
        }

        public void Dispose()
        {
            lock (_r._gate)
            {
                if (_r._live.TryGetValue(_id, out var l))
                {
                    l.Remove(_cts);
                    if (l.Count == 0)
                    {
                        _r._live.Remove(_id);
                    }
                }
            }
        }
    }
}
