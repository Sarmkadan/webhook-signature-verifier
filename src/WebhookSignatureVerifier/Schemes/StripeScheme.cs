namespace WebhookSignatureVerifier.Schemes;

/// <summary>
/// Stripe-format <c>Stripe-Signature: t=&lt;unix&gt;,v1=&lt;hex&gt;[,v1=...]</c>, HMAC-SHA256 over <c>{t}.{body}</c>.
/// </summary>
public sealed class StripeScheme : IWebhookScheme, ITimestampToleranceScheme
{
    public const string SignatureHeader = "Stripe-Signature";

    public StripeScheme(TimeSpan? tolerance = null)
    {
        Tolerance = tolerance ?? TimeSpan.FromMinutes(5);
    }

    public string Name => "stripe";

    public TimeSpan Tolerance { get; }

    public WebhookVerificationResult Verify(WebhookRequest request, WebhookSecretRing secrets, TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(timeProvider);

        var header = request.GetHeader(SignatureHeader);
        if (header is null)
        {
            return WebhookVerificationResult.Failure(WebhookFailureReason.MissingHeader, $"{SignatureHeader} is required.");
        }

        string? ts = null;
        var candidates = new List<byte[]>();
        foreach (var part in header.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var eq = part.IndexOf('=', StringComparison.Ordinal);
            if (eq <= 0)
            {
                continue;
            }

            var key = part[..eq];
            var value = part[(eq + 1)..];
            if (key == "t")
            {
                if (ts is not null)
                {
                    return WebhookVerificationResult.Failure(WebhookFailureReason.MalformedHeader, "Duplicate t= element.");
                }

                ts = value;
            }
            else if (key == "v1" && HmacSignature.TryDecodeHex(value) is { } decoded)
            {
                candidates.Add(decoded);
            }
        }

        if (!HmacSignature.TryParseUnixSeconds(ts, out var timestamp))
        {
            return WebhookVerificationResult.Failure(WebhookFailureReason.MalformedHeader, "Missing or invalid t= element.");
        }

        if (candidates.Count == 0)
        {
            return WebhookVerificationResult.Failure(WebhookFailureReason.MalformedHeader, "No v1= signature present.");
        }

        if (HmacSignature.CheckTolerance(timestamp, timeProvider, Tolerance) is { } late)
        {
            return late;
        }

        var payload = SignedPayload.Build($"{ts}.", request.Body.Span);
        // Key replay detection on the signature that matched, not on header position: Stripe does not guarantee v1 order,
        // and a replay with reordered or extra v1 entries must map to the same key.
        return HmacSignature.FindMatch(HmacAlgorithm.Sha256, secrets, payload, candidates) is { } matched
            ? WebhookVerificationResult.Success($"{ts}:{Convert.ToHexStringLower(matched)}", timestamp)
            : WebhookVerificationResult.Failure(WebhookFailureReason.SignatureMismatch, "No v1 signature matched an active secret.");
    }
}
