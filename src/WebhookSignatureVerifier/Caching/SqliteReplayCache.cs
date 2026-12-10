using Microsoft.Data.Sqlite;

namespace WebhookSignatureVerifier.Caching;

/// <summary>
/// Replay cache persisted in SQLite, so it survives restarts and can be shared by processes on one host.
/// </summary>
public sealed class SqliteReplayCache : IReplayCache, IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly TimeProvider _time;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private int _registrations;

    public SqliteReplayCache(string connectionString, TimeProvider? timeProvider = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(connectionString);
        _time = timeProvider ?? TimeProvider.System;
        _connection = new SqliteConnection(connectionString);
        _connection.Open();
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = """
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
        var now = _time.GetUtcNow().ToUnixTimeMilliseconds();
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await using var cmd = _connection.CreateCommand();
            var purgeAll = ++_registrations % 256 == 0;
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
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose()
    {
        _connection.Dispose();
        _gate.Dispose();
    }
}
