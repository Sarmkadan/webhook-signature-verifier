using Microsoft.Data.Sqlite;

namespace WebhookSignatureVerifier.Caching;

/// <summary>
/// Replay cache persisted in SQLite, so it survives restarts and can be shared by processes on one host.
/// Every call takes a pooled connection, so calls run concurrently; a writer that finds the database locked waits up to 5 seconds before failing.
/// </summary>
public sealed class SqliteReplayCache : IReplayCache, IDisposable, IAsyncDisposable
{
    private const string BusyTimeoutSql = "PRAGMA busy_timeout = 5000;";

    private readonly string _connectionString;
    private readonly TimeProvider _time;
    private readonly int _purgeEvery;
    private long _registrations;
    private int _disposed;

    /// <param name="connectionString">SQLite connection string, for example <c>Data Source=webhooks.db</c>. The database and table are created if missing.</param>
    /// <param name="timeProvider">Clock used for expiry checks; defaults to <see cref="TimeProvider.System"/>.</param>
    /// <param name="purgeEvery">Every <paramref name="purgeEvery"/>th call on this instance deletes all expired rows instead of only the rows for the requested key. Must be at least 1.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="purgeEvery"/> is less than 1.</exception>
    public SqliteReplayCache(string connectionString, TimeProvider? timeProvider = null, int purgeEvery = 256)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionString);
        ArgumentOutOfRangeException.ThrowIfLessThan(purgeEvery, 1);
        _connectionString = connectionString;
        _time = timeProvider ?? TimeProvider.System;
        _purgeEvery = purgeEvery;

        using var connection = new SqliteConnection(connectionString);
        connection.Open();
        using var cmd = connection.CreateCommand();
        cmd.CommandText = BusyTimeoutSql + """
            PRAGMA journal_mode = WAL;
            CREATE TABLE IF NOT EXISTS webhook_replay (
                key TEXT NOT NULL PRIMARY KEY,
                expires_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_webhook_replay_expires ON webhook_replay (expires_at);
            """;
        cmd.ExecuteNonQuery();
    }

    public async ValueTask<bool> TryRegisterAsync(string key, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(key);
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        var now = _time.GetUtcNow().ToUnixTimeMilliseconds();
        var purgeAll = Interlocked.Increment(ref _registrations) % _purgeEvery == 0;

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (var pragma = connection.CreateCommand())
        {
            pragma.CommandText = BusyTimeoutSql;
            await pragma.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        await using var cmd = connection.CreateCommand();
        cmd.CommandText = (purgeAll
            ? "DELETE FROM webhook_replay WHERE expires_at <= $now;"
            : "DELETE FROM webhook_replay WHERE key = $key AND expires_at <= $now;")
            + "INSERT OR IGNORE INTO webhook_replay (key, expires_at) VALUES ($key, $exp); SELECT changes();";
        cmd.Parameters.AddWithValue("$key", key);
        cmd.Parameters.AddWithValue("$now", now);
        cmd.Parameters.AddWithValue("$exp", expiresAt.ToUnixTimeMilliseconds());
        var changes = (long)(await cmd.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false) ?? 0L);
        return changes == 1;
    }

    public void Dispose()
    {
        Interlocked.Exchange(ref _disposed, 1);
    }

    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }
}
