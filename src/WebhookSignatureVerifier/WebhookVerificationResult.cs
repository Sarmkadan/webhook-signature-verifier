namespace WebhookSignatureVerifier;

/// <summary>Reason a webhook was rejected.</summary>
public enum WebhookFailureReason
{
    None = 0,
    MissingHeader,
    MalformedHeader,
    SignatureMismatch,
    TimestampOutOfTolerance,
    Replayed,
    UnknownScheme,
    BodyTooLarge,
}

/// <summary>Outcome of verifying a single webhook delivery.</summary>
public sealed record WebhookVerificationResult
{
    private WebhookVerificationResult(bool isValid, WebhookFailureReason reason, string? detail, string? messageId, DateTimeOffset? timestamp)
    {
        IsValid = isValid;
        FailureReason = reason;
        Detail = detail;
        MessageId = messageId;
        Timestamp = timestamp;
    }

    public bool IsValid { get; }

    public WebhookFailureReason FailureReason { get; }

    /// <summary>Human-readable explanation; never contains secrets or expected signatures.</summary>
    public string? Detail { get; }

    /// <summary>Delivery identifier used for replay detection, when the scheme provides one.</summary>
    public string? MessageId { get; }

    /// <summary>Signed timestamp, when the scheme provides one.</summary>
    public DateTimeOffset? Timestamp { get; }

    public static WebhookVerificationResult Success(string? messageId = null, DateTimeOffset? timestamp = null)
    {
        return new WebhookVerificationResult(true, WebhookFailureReason.None, null, messageId, timestamp);
    }

    public static WebhookVerificationResult Failure(WebhookFailureReason reason, string detail)
    {
        if (reason == WebhookFailureReason.None)
        {
            throw new ArgumentException("A failure needs a reason.", nameof(reason));
        }

        return new WebhookVerificationResult(false, reason, detail, null, null);
    }
}
