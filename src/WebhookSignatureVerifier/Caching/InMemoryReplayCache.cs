using System.Collections.Concurrent;

namespace WebhookSignatureVerifier.Caching;

/// <summary>Process-local replay cache. Suitable for a single instance; use a shared store when scaled out.</summary>
public sealed class InMemoryReplayCache : IReplayCache
{
    private const int PurgeEvery = 256;
    private readonly ConcurrentDictionary<string, DateTimeOffset> _entries = new(StringComparer.Ordinal);
    private readonly TimeProvider _time;
    private int _registrations;

    public InMemoryReplayCache(TimeProvider? timeProvider = null)
    {
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Gets the number of entries currently held, including expired ones not yet purged.</summary>
    public int Count => _entries.Count;

    public ValueTask<bool> TryRegisterAsync(string key, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(key);
        var now = _time.GetUtcNow();
        if (Interlocked.Increment(ref _registrations) % PurgeEvery == 0)
        {
            Purge(now);
        }

        while (true)
        {
            if (_entries.TryAdd(key, expiresAt))
            {
                return ValueTask.FromResult(true);
            }

            if (!_entries.TryGetValue(key, out var existing))
            {
                continue; // removed concurrently, retry the add
            }

            if (existing > now)
            {
                return ValueTask.FromResult(false);
            }

            if (_entries.TryUpdate(key, expiresAt, existing))
            {
                return ValueTask.FromResult(true);
            }
        }
    }

    /// <summary>Removes expired entries.</summary>
    public void Purge(DateTimeOffset now)
    {
        foreach (var entry in _entries)
        {
            if (entry.Value <= now)
            {
                _entries.TryRemove(entry);
            }
        }
    }
}
