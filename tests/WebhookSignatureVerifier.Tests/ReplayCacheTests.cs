using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Caching;

namespace WebhookSignatureVerifier.Tests;

public sealed class ReplayCacheTests : IDisposable
{
    private readonly FakeTimeProvider _time = new(DateTimeOffset.FromUnixTimeSeconds(1_700_000_000));
    private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"wsv-{Guid.NewGuid():N}.db");

    public static TheoryData<string> Kinds => new() { "memory", "sqlite" };

    private IReplayCache Create(string kind) => kind == "memory"
        ? new InMemoryReplayCache(_time)
        : new SqliteReplayCache($"Data Source={_dbPath};Pooling=False", _time);

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task TryRegister_SecondTime_ReturnsFalse(string kind)
    {
        var cache = Create(kind);
        Assert.True(await cache.TryRegisterAsync("a", _time.GetUtcNow().AddMinutes(5)));
        Assert.False(await cache.TryRegisterAsync("a", _time.GetUtcNow().AddMinutes(5)));
        Assert.True(await cache.TryRegisterAsync("b", _time.GetUtcNow().AddMinutes(5)));
        (cache as IDisposable)?.Dispose();
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task TryRegister_AfterExpiry_ReturnsTrue(string kind)
    {
        var cache = Create(kind);
        Assert.True(await cache.TryRegisterAsync("a", _time.GetUtcNow().AddMinutes(5)));
        _time.Advance(TimeSpan.FromMinutes(5));
        Assert.True(await cache.TryRegisterAsync("a", _time.GetUtcNow().AddMinutes(5)));
        (cache as IDisposable)?.Dispose();
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task TryRegister_Concurrent_ExactlyOneWins(string kind)
    {
        var cache = Create(kind);
        var exp = _time.GetUtcNow().AddMinutes(5);
        var results = await Task.WhenAll(Enumerable.Range(0, 32).Select(_ => Task.Run(async () => await cache.TryRegisterAsync("same", exp))));
        Assert.Single(results, r => r);
        (cache as IDisposable)?.Dispose();
    }

    [Fact]
    public async Task Sqlite_SurvivesReopen()
    {
        var cs = $"Data Source={_dbPath};Pooling=False";
        using (var first = new SqliteReplayCache(cs, _time))
        {
            Assert.True(await first.TryRegisterAsync("k", _time.GetUtcNow().AddMinutes(5)));
        }

        using var second = new SqliteReplayCache(cs, _time);
        Assert.False(await second.TryRegisterAsync("k", _time.GetUtcNow().AddMinutes(5)));
    }

    [Fact]
    public async Task InMemory_Purge_RemovesExpired()
    {
        var cache = new InMemoryReplayCache(_time);
        await cache.TryRegisterAsync("a", _time.GetUtcNow().AddSeconds(1));
        await cache.TryRegisterAsync("b", _time.GetUtcNow().AddHours(1));
        cache.Purge(_time.GetUtcNow().AddSeconds(2));
        Assert.Equal(1, cache.Count);
    }

    public void Dispose()
    {
        foreach (var suffix in new[] { "", "-wal", "-shm" })
        {
            File.Delete(_dbPath + suffix);
        }
    }
}
