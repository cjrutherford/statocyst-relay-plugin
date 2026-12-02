using System.Reflection;
using Jellyfin.Plugin.StatocystRelay.Connector;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.StatocystRelay;

/// <summary>Hosts the connector lifecycle for the lifetime of the Jellyfin server.</summary>
public sealed class RelayHost : BackgroundService
{
    private readonly ConnectorLifecycle _lifecycle;

    /// <summary>Initializes a new instance of the <see cref="RelayHost"/> class.</summary>
    /// <param name="lifecycle">The lifecycle.</param>
    public RelayHost(ConnectorLifecycle lifecycle) => _lifecycle = lifecycle;

    /// <summary>Builds the production lifecycle: HTTP control-plane client, identity file and certificate store under the data dir.</summary>
    /// <param name="svc">Security state (identity key, certificate store).</param>
    /// <param name="runner">Tunnel runner.</param>
    /// <param name="log">Logger.</param>
    /// <param name="jellyfinVersion">Jellyfin version.</param>
    /// <returns>The lifecycle.</returns>
    public static ConnectorLifecycle Create(RelayServices svc, ITunnelRunner runner, ILogger log, string jellyfinVersion)
    {
        Func<RelaySettings> settings = () => RelaySettings.From(Plugin.Instance?.Configuration ?? new Configuration.PluginConfiguration(), Environment.GetEnvironmentVariable);
        var api = new ConnectorApi(ConnectorApi.CreateClient(settings().ExtraRootsFile));
        var ids = new ConnectorIdentityStore(svc.Dir);
        var version = Assembly.GetExecutingAssembly().GetName().Version?.ToString();
        return new ConnectorLifecycle(api, ids, svc.Store, runner, settings, RelayStatus.Board, log, new LifecycleOptions { PluginVersion = version, JellyfinVersion = jellyfinVersion });
    }

    /// <inheritdoc />
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => _lifecycle.RunAsync(stoppingToken);
}
