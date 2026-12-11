using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Caching;

namespace WebhookSignatureVerifier.Tests;

public sealed class ReplayCacheContractTests : IDisposable
{
    private readonly FakeTimeProvider _time = new(DateTimeOffset.FromUnixTimeSeconds(1_700_000_000));
    private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"wsv-contract-{Guid.NewGuid():N}.db");

    public static TheoryData<string> Kinds => new() { "memory", "sqlite" };

    private IReplayCache Create(string kind) => kind == "memory"
        ? new InMemoryReplayCache(_time)
        : new SqliteReplayCache($"Data Source={_dbPath};Pooling=False", _time);

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task Key_IsCaseSensitiveAndOrdinal(string kind)
    {
        var cache = Create(kind);
        var exp = _time.GetUtcNow().AddMinutes(5);

        Assert.True(await cache.TryRegisterAsync("A", exp));
        Assert.True(await cache.TryRegisterAsync("a", exp));

        const string precomposed = "é";
        const string decomposed = "é";
        Assert.True(await cache.TryRegisterAsync(precomposed, exp));
        Assert.True(await cache.TryRegisterAsync(decomposed, exp));
        Assert.False(await cache.TryRegisterAsync(precomposed, exp));
        Assert.False(await cache.TryRegisterAsync(decomposed, exp));
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task Key_VeryLong_And_Unicode_Work(string kind)
    {
        var cache = Create(kind);
        var exp = _time.GetUtcNow().AddMinutes(5);
        var longKey = new string('x', 10_000);
        const string emojiKey = "delivery-🙂🔒-42";

        Assert.True(await cache.TryRegisterAsync(longKey, exp));
        Assert.False(await cache.TryRegisterAsync(longKey, exp));
        Assert.True(await cache.TryRegisterAsync(emojiKey, exp));
        Assert.False(await cache.TryRegisterAsync(emojiKey, exp));
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task ExpiryBoundary_EqualToNow_IsExpired(string kind)
    {
        var cache = Create(kind);
        var start = _time.GetUtcNow();
        Assert.True(await cache.TryRegisterAsync("exact", start.AddMinutes(5)));
        Assert.True(await cache.TryRegisterAsync("almost", start.AddMinutes(5)));

        _time.Advance(TimeSpan.FromMinutes(5) - TimeSpan.FromMilliseconds(1));
        Assert.False(await cache.TryRegisterAsync("almost", _time.GetUtcNow().AddMinutes(5)));

        _time.Advance(TimeSpan.FromMilliseconds(1));
        Assert.True(await cache.TryRegisterAsync("exact", _time.GetUtcNow().AddMinutes(5)));
        Assert.True(await cache.TryRegisterAsync("almost", _time.GetUtcNow().AddMinutes(5)));
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task ExpiresAtInThePast_IsRegisteredThenImmediatelyReusable(string kind)
    {
        var cache = Create(kind);
        var now = _time.GetUtcNow();

        Assert.True(await cache.TryRegisterAsync("past", now.AddSeconds(-1)));
        Assert.True(await cache.TryRegisterAsync("past", now.AddMinutes(1)));
        Assert.False(await cache.TryRegisterAsync("past", now.AddMinutes(1)));
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task Reregistration_AfterExpiry_UsesNewExpiry(string kind)
    {
        var cache = Create(kind);
        var start = _time.GetUtcNow();
        Assert.True(await cache.TryRegisterAsync("k", start.AddMinutes(5)));

        _time.Advance(TimeSpan.FromMinutes(5));
        Assert.True(await cache.TryRegisterAsync("k", _time.GetUtcNow().AddMinutes(5)));

        // The new expiry is start + 10 minutes; the key must stay blocked until then.
        _time.Advance(TimeSpan.FromMinutes(5) - TimeSpan.FromMilliseconds(1));
        Assert.False(await cache.TryRegisterAsync("k", _time.GetUtcNow().AddMinutes(5)));

        _time.Advance(TimeSpan.FromMilliseconds(1));
        Assert.True(await cache.TryRegisterAsync("k", _time.GetUtcNow().AddMinutes(5)));
    }

    [Fact]
    public async Task Cancelled_Token_Sqlite_Throws_AndDoesNotRegister()
    {
        var cache = new SqliteReplayCache($"Data Source={_dbPath};Pooling=False", _time);
        var exp = _time.GetUtcNow().AddMinutes(5);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await cache.TryRegisterAsync("cancelled", exp, cts.Token));

        Assert.True(await cache.TryRegisterAsync("cancelled", exp));
    }

    [Fact]
    public async Task Cancelled_Token_Memory_IgnoresToken_AndRegisters()
    {
        var cache = new InMemoryReplayCache(_time);
        var exp = _time.GetUtcNow().AddMinutes(5);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        Assert.True(await cache.TryRegisterAsync("cancelled", exp, cts.Token));
        Assert.False(await cache.TryRegisterAsync("cancelled", exp));
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task EmptyKey_Throws(string kind)
    {
        var cache = Create(kind);
        var exp = _time.GetUtcNow().AddMinutes(5);

        await Assert.ThrowsAsync<ArgumentException>(async () => await cache.TryRegisterAsync(string.Empty, exp));
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public async Task ManyKeys_10000_AllRegister_ThenAllRejected(string kind)
    {
        var cache = Create(kind);
        var exp = _time.GetUtcNow().AddMinutes(5);

        for (var i = 0; i < 10_000; i++)
        {
            Assert.True(await cache.TryRegisterAsync($"key-{i}", exp));
        }

        for (var i = 0; i < 10_000; i++)
        {
            Assert.False(await cache.TryRegisterAsync($"key-{i}", exp));
        }
    }

    [Fact]
    public async Task Sqlite_TwoInstancesSameFile_ExactlyOneWins()
    {
        var cs = $"Data Source={_dbPath};Pooling=False";
        var exp = _time.GetUtcNow().AddMinutes(5);
        await using var first = new SqliteReplayCache(cs, _time);
        await using var second = new SqliteReplayCache(cs, _time);

        var results = await Task.WhenAll(Enumerable.Range(0, 64).Select(i =>
            Task.Run(async () => await (i % 2 == 0 ? first : second).TryRegisterAsync("race", exp))));

        Assert.Single(results, r => r);
    }

    [Fact]
    public async Task Sqlite_TwoInstances_SecondSeesFirstsKeys()
    {
        var cs = $"Data Source={_dbPath};Pooling=False";
        var exp = _time.GetUtcNow().AddMinutes(5);
        await using var first = new SqliteReplayCache(cs, _time);
        await using var second = new SqliteReplayCache(cs, _time);

        Assert.True(await first.TryRegisterAsync("shared", exp));
        Assert.False(await second.TryRegisterAsync("shared", exp));
        Assert.True(await second.TryRegisterAsync("other", exp));
        Assert.False(await first.TryRegisterAsync("other", exp));
    }

    [Fact]
    public void Sqlite_UnwritablePath_ThrowsAtConstruction()
    {
        var missing = Path.Combine(Path.GetTempPath(), $"wsv-missing-{Guid.NewGuid():N}", "replay.db");

        Assert.Throws<SqliteException>(() => new SqliteReplayCache($"Data Source={missing};Pooling=False", _time));
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        foreach (var suffix in new[] { "", "-wal", "-shm" })
        {
            File.Delete(_dbPath + suffix);
        }
    }
}
