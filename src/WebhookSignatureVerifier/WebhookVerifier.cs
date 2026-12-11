using WebhookSignatureVerifier.Caching;

namespace WebhookSignatureVerifier;

/// <summary>Verifies deliveries against registered schemes and enforces replay protection.</summary>
public sealed class WebhookVerifier
{
    private readonly Dictionary<string, (IWebhookScheme Scheme, WebhookSecretRing Secrets)> _schemes;
    private readonly IReplayCache _replayCache;
    private readonly TimeProvider _time;

    public WebhookVerifier(WebhookVerificationOptions options, IReplayCache replayCache, TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(replayCache);
        ArgumentNullException.ThrowIfNull(timeProvider);
        _schemes = new(options.Registrations, StringComparer.OrdinalIgnoreCase);
        _replayCache = replayCache;
        _time = timeProvider;
        Options = options;
    }

    public WebhookVerificationOptions Options { get; }

    public bool HasScheme(string name) => _schemes.ContainsKey(name);

    public async ValueTask<WebhookVerificationResult> VerifyAsync(string schemeName, WebhookRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(schemeName);
        ArgumentNullException.ThrowIfNull(request);
        if (!_schemes.TryGetValue(schemeName, out var entry))
        {
            return WebhookVerificationResult.Failure(WebhookFailureReason.UnknownScheme, $"No webhook scheme named '{schemeName}' is registered.");
        }

        if (request.Body.Length > Options.MaxBodyBytes)
        {
            return WebhookVerificationResult.Failure(WebhookFailureReason.BodyTooLarge, $"Body exceeds {Options.MaxBodyBytes} bytes.");
        }

        var result = entry.Scheme.Verify(request, entry.Secrets, _time);
        if (!result.IsValid || result.MessageId is null || !Options.EnableReplayProtection)
        {
            return result;
        }

        var expires = _time.GetUtcNow() + Options.ReplayWindow;
        if (result.Timestamp is { } signed && entry.Scheme is ITimestampToleranceScheme timestamped)
        {
            // The id must outlive the window in which the signed timestamp is still acceptable.
            var notBefore = signed + timestamped.Tolerance + TimeSpan.FromSeconds(1);
            if (notBefore > expires)
            {
                expires = notBefore;
            }
        }

        var fresh = await _replayCache.TryRegisterAsync($"{entry.Scheme.Name}:{result.MessageId}", expires, cancellationToken).ConfigureAwait(false);
        return fresh
            ? result
            : WebhookVerificationResult.Failure(WebhookFailureReason.Replayed, "This delivery id was already accepted.");
    }
}
