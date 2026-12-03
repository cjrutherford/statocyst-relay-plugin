namespace Jellyfin.Plugin.StatocystRelay;

/// <summary>Snapshot of what the relay is doing, shown on the config page and used by tests.</summary>
public sealed class StatusBoard
{
    private readonly object _gate = new();
    private StatusData _data = new();

    /// <summary>Immutable status snapshot (serialised as camelCase JSON for the dashboard page; contains no secrets).</summary>
    public sealed record StatusData
    {
        /// <summary>Gets the lifecycle state: starting, disabled, registering, unlinked, not-entitled, requesting-certificate, connecting, online, reconnecting, error (and the older waiting-for-jellyfin, self-test-failed).</summary>
        public string State { get; init; } = "starting";

        public bool Enabled { get; init; } = true;

        /// <summary>Gets "relay" or "dev" (static token override).</summary>
        public string Mode { get; init; } = "relay";

        public string? Error { get; init; }

        public string? ErrorAt { get; init; }

        public string? SelfTest { get; init; }

        public string? Host { get; init; }

        public bool Linked { get; init; }

        public bool Entitled { get; init; }

        public string? EntitlementReason { get; init; }

        /// <summary>Gets the operator hold shown to the Jellyfin admin (null when not suspended).</summary>
        public string? SuspensionMessage { get; init; }

        public string? SuspensionReason { get; init; }

        public string? Until { get; init; }

        public string? AccountEmail { get; init; }

        public string? LinkCode { get; init; }

        public string? LinkCodeExpiresAt { get; init; }

        public string? DashboardUrl { get; init; }

        public string? BillingUrl { get; init; }

        public bool TunnelOnline { get; init; }

        public string? QuotaWarning { get; init; }

        public string? UsageMonth { get; init; }

        public long BytesIn { get; init; }

        public long BytesOut { get; init; }

        public long MonthlyBytesLimit { get; init; }

        public string? CertNotAfter { get; init; }

        public string? CertRenewAt { get; init; }

        public string? Spki { get; init; }

        public int CertificatesIssued { get; init; }

        public string? LastCertificateAt { get; init; }

        public string? PluginVersion { get; init; }
    }

    /// <summary>Gets the current snapshot.</summary>
    public StatusData Current
    {
        get { lock (_gate) { return _data; } }
    }

    /// <summary>Atomically replaces the snapshot.</summary>
    /// <param name="f">Transformation.</param>
    public void Update(Func<StatusData, StatusData> f)
    {
        lock (_gate)
        {
            _data = f(_data);
        }
    }
}

/// <summary>Process-wide status (what the dashboard page reads).</summary>
public static class RelayStatus
{
    /// <summary>Gets the board the plugin publishes to.</summary>
    public static StatusBoard Board { get; } = new();

    public static StatusBoard.StatusData Current => Board.Current;

    public static void Update(Func<StatusBoard.StatusData, StatusBoard.StatusData> f) => Board.Update(f);
}
