using Jellyfin.Plugin.StatocystRelay.Connector;
using MediaBrowser.Common.Configuration;
using MediaBrowser.Controller;
using MediaBrowser.Controller.Plugins;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Jellyfin.Plugin.StatocystRelay;

/// <summary>Registers the relay background service (replaces IServerEntryPoint in 10.11).</summary>
public class PluginServiceRegistrator : IPluginServiceRegistrator
{
    /// <inheritdoc />
    public void RegisterServices(IServiceCollection serviceCollection, IServerApplicationHost applicationHost)
    {
        var version = applicationHost.ApplicationVersionString;
        serviceCollection.AddSingleton<RelayServices>();
        serviceCollection.AddSingleton<RelayService>(sp => new RelayService(
            sp.GetRequiredService<ILogger<RelayService>>(),
            sp.GetRequiredService<IConfigurationManager>(),
            sp.GetRequiredService<RelayServices>(),
            version,
            sp.GetRequiredService<MediaBrowser.Controller.Library.ILibraryManager>(),
            sp.GetRequiredService<MediaBrowser.Controller.MediaEncoding.IMediaEncoder>()));
        serviceCollection.AddSingleton<ConnectorLifecycle>(sp => RelayHost.Create(
            sp.GetRequiredService<RelayServices>(),
            sp.GetRequiredService<RelayService>(),
            sp.GetRequiredService<ILoggerFactory>().CreateLogger("Jellyfin.Plugin.StatocystRelay.Connector"),
            version));
        serviceCollection.AddHostedService<RelayHost>();
        serviceCollection.AddTransient<Microsoft.AspNetCore.Hosting.IStartupFilter, RelayTrustStartupFilter>();
    }
}
