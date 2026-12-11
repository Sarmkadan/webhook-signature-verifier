using System.Net;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.AspNetCore;
using WebhookSignatureVerifier.Caching;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public sealed class AspNetCoreRegistrationTests : IDisposable
{
    private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"wsv-{Guid.NewGuid():N}.db");
    private readonly string _cs;

    public AspNetCoreRegistrationTests()
    {
        _cs = $"Data Source={_dbPath};Pooling=False";
    }

    [Fact]
    public void Default_ResolvesInMemoryCacheAndSystemTime()
    {
        var services = new ServiceCollection();
        services.AddWebhookVerification(o => o.AddGitHub("gh-secret"));
        using var provider = services.BuildServiceProvider();

        Assert.IsType<InMemoryReplayCache>(provider.GetRequiredService<IReplayCache>());
        Assert.Same(TimeProvider.System, provider.GetRequiredService<TimeProvider>());
    }

    [Fact]
    public void CustomReplayCacheRegisteredFirst_IsKept()
    {
        var custom = new FakeReplayCache();
        var services = new ServiceCollection();
        services.AddSingleton<IReplayCache>(custom);
        services.AddWebhookVerification(o => o.AddGitHub("gh-secret"));
        using var provider = services.BuildServiceProvider();

        Assert.Same(custom, provider.GetRequiredService<IReplayCache>());
    }

    [Fact]
    public async Task FakeTimeProviderRegisteredFirst_DrivesDefaultCache()
    {
        var time = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(1_700_000_000));
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(time);
        services.AddWebhookVerification(o => o.AddGitHub("gh-secret"));
        using var provider = services.BuildServiceProvider();
        var cache = provider.GetRequiredService<IReplayCache>();

        Assert.True(await cache.TryRegisterAsync("k", time.GetUtcNow().AddMinutes(5)));
        Assert.False(await cache.TryRegisterAsync("k", time.GetUtcNow().AddMinutes(5)));
        time.Advance(TimeSpan.FromMinutes(5));
        Assert.True(await cache.TryRegisterAsync("k", time.GetUtcNow().AddMinutes(5)));
    }

    [Fact]
    public void AddSqliteReplayCache_AfterAddWebhookVerification_Replaces()
    {
        var services = new ServiceCollection();
        services.AddWebhookVerification(o => o.AddGitHub("gh-secret"));
        services.AddSqliteReplayCache(_cs);
        using var provider = services.BuildServiceProvider();

        Assert.IsType<SqliteReplayCache>(provider.GetRequiredService<IReplayCache>());
        Assert.Single(services, d => d.ServiceType == typeof(IReplayCache));
    }

    [Fact]
    public void AddSqliteReplayCache_BeforeAddWebhookVerification_IsKept()
    {
        var services = new ServiceCollection();
        services.AddSqliteReplayCache(_cs);
        services.AddWebhookVerification(o => o.AddGitHub("gh-secret"));
        using var provider = services.BuildServiceProvider();

        Assert.IsType<SqliteReplayCache>(provider.GetRequiredService<IReplayCache>());
        Assert.Single(services, d => d.ServiceType == typeof(IReplayCache));
    }

    [Fact]
    public async Task ProviderDispose_DisposesSqliteCache()
    {
        var services = new ServiceCollection();
        services.AddWebhookVerification(o => o.AddGitHub("gh-secret"));
        services.AddSqliteReplayCache(_cs);
        var provider = services.BuildServiceProvider();
        var cache = provider.GetRequiredService<IReplayCache>();
        Assert.IsType<SqliteReplayCache>(cache);

        provider.Dispose();
        DeleteDatabaseFiles();

        await Assert.ThrowsAnyAsync<Exception>(async () =>
            await cache.TryRegisterAsync("k", DateTimeOffset.UtcNow.AddMinutes(5)));
    }

    [Theory]
    [InlineData("services")]
    [InlineData("configure")]
    [InlineData("sqlite")]
    public void NullArguments_Throw(string nullArgument)
    {
        Action act = nullArgument switch
        {
            "services" => () => ((IServiceCollection)null!).AddWebhookVerification(o => o.AddGitHub("gh-secret")),
            "configure" => () => new ServiceCollection().AddWebhookVerification(null!),
            "sqlite" => () => ((IServiceCollection)null!).AddSqliteReplayCache(_cs),
            _ => throw new ArgumentOutOfRangeException(nameof(nullArgument)),
        };
        Assert.Throws<ArgumentNullException>(act);
    }

    [Fact]
    public void Accessors_OnUnverifiedContext_ReturnEmptyAndNull()
    {
        var http = new DefaultHttpContext();

        Assert.True(http.GetWebhookBody().IsEmpty);
        Assert.Null(http.GetWebhookResult());
    }

    [Fact]
    public async Task RequireWebhookSignature_OnMapPut_VerifiesPutRequests()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddWebhookVerification(o => o.AddGitHub("gh-secret"));
        await using var app = builder.Build();
        app.MapPut("/p", () => Results.Ok()).RequireWebhookSignature("github");
        await app.StartAsync();
        using var client = app.GetTestClient();

        const string body = "{\"zen\":\"ok\"}";
        var signed = new HttpRequestMessage(HttpMethod.Put, "/p") { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        signed.Headers.Add(GitHubScheme.SignatureHeader, "sha256=" + TestSigning.HexHmac("gh-secret", body));
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(signed)).StatusCode);

        var unsigned = new HttpRequestMessage(HttpMethod.Put, "/p") { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        Assert.Equal(HttpStatusCode.BadRequest, (await client.SendAsync(unsigned)).StatusCode);
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        DeleteDatabaseFiles();
    }

    private void DeleteDatabaseFiles()
    {
        foreach (var suffix in new[] { "", "-wal", "-shm" })
        {
            File.Delete(_dbPath + suffix);
        }
    }

    private sealed class FakeReplayCache : IReplayCache
    {
        public ValueTask<bool> TryRegisterAsync(string key, DateTimeOffset expiresAt, CancellationToken cancellationToken = default) => ValueTask.FromResult(true);
    }
}
