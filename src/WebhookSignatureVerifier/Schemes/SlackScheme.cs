namespace WebhookSignatureVerifier.Schemes;

/// <summary>
/// Slack request signing: <c>X-Slack-Signature: v0=&lt;hex&gt;</c>, HMAC-SHA256 over <c>v0:{X-Slack-Request-Timestamp}:{body}</c>.
/// </summary>
public sealed class SlackScheme : IWebhookScheme, ITimestampToleranceScheme
{
    public const string SignatureHeader = "X-Slack-Signature";
    public const string TimestampHeader = "X-Slack-Request-Timestamp";
    private const string Prefix = "v0=";

    /// <param name="tolerance">Accepted clock skew, from zero to 24 hours; <c>null</c> means 5 minutes.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="tolerance"/> is negative or longer than 24 hours.</exception>
    public SlackScheme(TimeSpan? tolerance = null)
    {
        var value = tolerance ?? TimeSpan.FromMinutes(5);
        if (value < TimeSpan.Zero || value > TimeSpan.FromHours(24))
        {
            throw new ArgumentOutOfRangeException(nameof(tolerance), value, "Tolerance must be between 0 and 24 hours.");
        }

        Tolerance = value;
    }

    public string Name => "slack";

    public TimeSpan Tolerance { get; }

    public WebhookVerificationResult Verify(WebhookRequest request, WebhookSecretRing secrets, TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(timeProvider);

        var sig = request.GetHeader(SignatureHeader);
        var ts = request.GetHeader(TimestampHeader);
        if (sig is null || ts is null)
        {
            return WebhookVerificationResult.Failure(WebhookFailureReason.MissingHeader, $"{SignatureHeader} and {TimestampHeader} are required.");
        }

        if (!HmacSignature.TryParseUnixSeconds(ts, out var timestamp))
        {
            return WebhookVerificationResult.Failure(WebhookFailureReason.MalformedHeader, $"{TimestampHeader} is not a unix timestamp.");
        }

        if (!sig.StartsWith(Prefix, StringComparison.Ordinal) || HmacSignature.TryDecodeHex(sig[Prefix.Length..]) is not { } candidate)
        {
            return WebhookVerificationResult.Failure(WebhookFailureReason.MalformedHeader, $"{SignatureHeader} must be 'v0=<hex>'.");
        }

        if (HmacSignature.CheckTolerance(timestamp, timeProvider, Tolerance) is { } late)
        {
            return late;
        }

        var payload = SignedPayload.Build($"v0:{ts}:", request.Body.Span);
        return HmacSignature.MatchesAny(HmacAlgorithm.Sha256, secrets, payload, [candidate])
            ? WebhookVerificationResult.Success($"{ts}:{sig[Prefix.Length..].ToLowerInvariant()}", timestamp)
            : WebhookVerificationResult.Failure(WebhookFailureReason.SignatureMismatch, "Signature did not match an active secret.");
    }
}
