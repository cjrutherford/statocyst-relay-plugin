using MediaBrowser.Controller;
using MediaBrowser.Controller.Plugins;
using Microsoft.Extensions.DependencyInjection;

namespace Jellyfin.Plugin.StatocystRelay;

/// <summary>Registers the relay background service (replaces IServerEntryPoint in 10.11).</summary>
public class PluginServiceRegistrator : IPluginServiceRegistrator
{
    /// <inheritdoc />
    public void RegisterServices(IServiceCollection serviceCollection, IServerApplicationHost applicationHost)
    {
        serviceCollection.AddSingleton<RelayServices>();
        serviceCollection.AddHostedService<RelayService>();
        serviceCollection.AddTransient<Microsoft.AspNetCore.Hosting.IStartupFilter, RelayTrustStartupFilter>();
    }
}
