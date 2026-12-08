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
        // one media pipeline (and one ffmpeg budget) shared by relay and direct shares
        serviceCollection.AddSingleton<Sharing.JellyfinShareMedia>(sp => new Sharing.JellyfinShareMedia(
            sp.GetRequiredService<MediaBrowser.Controller.Library.ILibraryManager>(),
            sp.GetRequiredService<MediaBrowser.Controller.MediaEncoding.IMediaEncoder>(),
            sp.GetRequiredService<RelayServices>().Dir,
            sp.GetRequiredService<ILoggerFactory>().CreateLogger("Jellyfin.Plugin.StatocystRelay.Sharing")));
        serviceCollection.AddSingleton<Sharing.DirectSharing>(sp => Sharing.DirectSharingFactory.Create(
            sp.GetRequiredService<RelayServices>(),
            sp.GetRequiredService<Sharing.JellyfinShareMedia>(),
            sp.GetRequiredService<IConfigurationManager>(),
            sp.GetRequiredService<ILoggerFactory>().CreateLogger("Jellyfin.Plugin.StatocystRelay.DirectShare")));
        serviceCollection.AddSingleton<RelayService>(sp => new RelayService(
            sp.GetRequiredService<ILogger<RelayService>>(),
            sp.GetRequiredService<IConfigurationManager>(),
            sp.GetRequiredService<RelayServices>(),
            version,
            sp.GetRequiredService<MediaBrowser.Controller.Library.ILibraryManager>(),
            sp.GetRequiredService<MediaBrowser.Controller.MediaEncoding.IMediaEncoder>(),
            sp.GetRequiredService<Sharing.JellyfinShareMedia>()));
        serviceCollection.AddSingleton<ConnectorLifecycle>(sp => RelayHost.Create(
            sp.GetRequiredService<RelayServices>(),
            sp.GetRequiredService<RelayService>(),
            sp.GetRequiredService<ILoggerFactory>().CreateLogger("Jellyfin.Plugin.StatocystRelay.Connector"),
            version));
        serviceCollection.AddSingleton<Ot.OtSignIn>(sp =>
        {
            var svc = sp.GetRequiredService<RelayServices>();
            var lifecycle = sp.GetRequiredService<ConnectorLifecycle>();
            return new Ot.OtSignIn(svc.OtHttp.Value, new Ot.PluginOtConfig(), svc.OtVerifier, lifecycle.ClaimAsync);
        });
        serviceCollection.AddSingleton<Account.AccountService>(sp =>
        {
            var svc = sp.GetRequiredService<RelayServices>();
            var verifier = new Account.JellyfinAssertionVerifier(
                svc.OtVerifier,
                svc.AccountJti,
                () => new Ot.PluginOtConfig().Endpoints,
                () => Account.JellyfinAssertionVerifier.NormalizeSid(applicationHost.SystemId.ToString()!));
            return new Account.AccountService(
                verifier,
                svc.AccountLinks,
                new Account.JellyfinAccountUsers(sp.GetRequiredService<MediaBrowser.Controller.Library.IUserManager>()),
                new Account.JellyfinAccountSessions(sp.GetRequiredService<MediaBrowser.Controller.Session.ISessionManager>()),
                Account.PluginAccountSettings.Get,
                new Account.FixedWindowRateLimiter(20, TimeSpan.FromMinutes(1)));
        });
        serviceCollection.AddHostedService<RelayHost>();
        serviceCollection.AddTransient<Microsoft.AspNetCore.Hosting.IStartupFilter, RelayTrustStartupFilter>();
    }
}
