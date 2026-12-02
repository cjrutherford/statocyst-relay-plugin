namespace Jellyfin.Plugin.StatocystRelay;

/// <summary>Snapshot of what the relay is doing, shown on the config page and used by tests.</summary>
public static class RelayStatus
{
    private static readonly object Gate = new();
    private static StatusData _data = new();

    /// <summary>Immutable status snapshot.</summary>
    public sealed record StatusData
    {
        public string State { get; init; } = "starting";

        public string? Error { get; init; }

        public string? SelfTest { get; init; }

        public string? Host { get; init; }

        public string? CertNotAfter { get; init; }

        public string? CertRenewAt { get; init; }

        public string? Spki { get; init; }

        public int CertificatesIssued { get; init; }

        public string? LastCertificateAt { get; init; }
    }

    public static StatusData Current
    {
        get { lock (Gate) { return _data; } }
    }

    public static void Update(Func<StatusData, StatusData> f)
    {
        lock (Gate)
        {
            _data = f(_data);
        }
    }
}
