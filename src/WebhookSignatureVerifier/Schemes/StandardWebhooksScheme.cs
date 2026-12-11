namespace WebhookSignatureVerifier.Schemes;

/// <summary>
/// Standard Webhooks (https://www.standardwebhooks.com/) symmetric <c>v1</c> signatures:
/// HMAC-SHA256 over <c>{webhook-id}.{webhook-timestamp}.{body}</c>, base64-encoded.
/// </summary>
public sealed class StandardWebhooksScheme : IWebhookScheme, ITimestampToleranceScheme
{
    public const string IdHeader = "webhook-id";
    public const string TimestampHeader = "webhook-timestamp";
    public const string SignatureHeader = "webhook-signature";

    public StandardWebhooksScheme(TimeSpan? tolerance = null)
    {
        Tolerance = tolerance ?? TimeSpan.FromMinutes(5);
    }

    public string Name => "standard-webhooks";

    public TimeSpan Tolerance { get; }

    public WebhookVerificationResult Verify(WebhookRequest request, WebhookSecretRing secrets, TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(timeProvider);

        var id = request.GetHeader(IdHeader);
        var ts = request.GetHeader(TimestampHeader);
        var sig = request.GetHeader(SignatureHeader);
        if (id is null || ts is null || sig is null)
        {
            return WebhookVerificationResult.Failure(WebhookFailureReason.MissingHeader, "webhook-id, webhook-timestamp and webhook-signature are required.");
        }

        if (!HmacSignature.TryParseUnixSeconds(ts, out var timestamp))
        {
            return WebhookVerificationResult.Failure(WebhookFailureReason.MalformedHeader, "webhook-timestamp is not a unix timestamp.");
        }

        if (HmacSignature.CheckTolerance(timestamp, timeProvider, Tolerance) is { } late)
        {
            return late;
        }

        var candidates = new List<byte[]>();
        foreach (var entry in sig.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            var comma = entry.IndexOf(',', StringComparison.Ordinal);
            if (comma <= 0 || entry[..comma] != "v1")
            {
                continue; // other versions (for example v1a, asymmetric) are not handled here
            }

            if (HmacSignature.TryDecodeBase64(entry[(comma + 1)..]) is { } decoded)
            {
                candidates.Add(decoded);
            }
        }

        if (candidates.Count == 0)
        {
            return WebhookVerificationResult.Failure(WebhookFailureReason.MalformedHeader, "webhook-signature has no v1 signature.");
        }

        var payload = SignedPayload.Build($"{id}.{ts}.", request.Body.Span);
        return HmacSignature.MatchesAny(HmacAlgorithm.Sha256, secrets, payload, candidates)
            ? WebhookVerificationResult.Success(id, timestamp)
            : WebhookVerificationResult.Failure(WebhookFailureReason.SignatureMismatch, "No v1 signature matched an active secret.");
    }
}
