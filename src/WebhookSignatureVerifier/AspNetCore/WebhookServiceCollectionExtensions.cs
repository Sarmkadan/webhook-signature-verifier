using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using WebhookSignatureVerifier.Caching;

namespace WebhookSignatureVerifier.AspNetCore;

public static class WebhookServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="WebhookVerifier"/>. Uses <see cref="InMemoryReplayCache"/> and <see cref="TimeProvider.System"/>
    /// unless other <see cref="IReplayCache"/> / <see cref="TimeProvider"/> services are registered first.
    /// Repeated calls accumulate into one <see cref="WebhookVerificationOptions"/> instance.
    /// </summary>
    public static IServiceCollection AddWebhookVerification(this IServiceCollection services, Action<WebhookVerificationOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        var existing = services.FirstOrDefault(d => d.ServiceType == typeof(WebhookVerificationOptions) && d.ImplementationInstance is not null);
        if (existing?.ImplementationInstance is WebhookVerificationOptions shared)
        {
            configure(shared);
        }
        else
        {
            var options = new WebhookVerificationOptions();
            configure(options);
            services.AddSingleton(options);
        }

        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IReplayCache>(sp => new InMemoryReplayCache(sp.GetRequiredService<TimeProvider>()));
        services.TryAddSingleton<WebhookVerifier>();
        services.AddProblemDetails();
        return services;
    }

    /// <summary>Uses a SQLite-backed replay cache instead of the in-memory default.</summary>
    public static IServiceCollection AddSqliteReplayCache(this IServiceCollection services, string connectionString)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.RemoveAll<IReplayCache>();
        services.AddSingleton<IReplayCache>(sp => new SqliteReplayCache(connectionString, sp.GetService<TimeProvider>()));
        return services;
    }
}
