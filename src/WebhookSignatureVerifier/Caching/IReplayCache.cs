namespace WebhookSignatureVerifier.Caching;

/// <summary>Remembers delivery ids so that a captured, validly signed request cannot be replayed.</summary>
public interface IReplayCache
{
    /// <summary>
    /// Atomically records <paramref name="key"/> until <paramref name="expiresAt"/>.
    /// Returns <c>false</c> when the key is already recorded and has not expired (a replay).
    /// </summary>
    ValueTask<bool> TryRegisterAsync(string key, DateTimeOffset expiresAt, CancellationToken cancellationToken = default);
}
