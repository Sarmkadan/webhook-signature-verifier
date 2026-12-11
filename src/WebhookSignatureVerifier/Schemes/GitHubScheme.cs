namespace WebhookSignatureVerifier.Schemes;

/// <summary>What a verified GitHub delivery is de-duplicated by.</summary>
public enum GitHubReplayKey
{
    /// <summary>
    /// The <c>X-GitHub-Delivery</c> header. It is not covered by the signature, so a replayer can change it
    /// or drop it; this key only de-duplicates honest redeliveries.
    /// </summary>
    DeliveryId,

    /// <summary>
    /// The decoded signature, lower-case hex. It is bound to the signed body, so a replay is caught regardless
    /// of headers. A byte-identical body is rejected while it is within the replay window.
    /// </summary>
    Signature,
}

/// <summary>GitHub <c>X-Hub-Signature-256: sha256=&lt;hex&gt;</c> over the raw body.</summary>
public sealed class GitHubScheme : IWebhookScheme
{
    public const string SignatureHeader = "X-Hub-Signature-256";
    public const string DeliveryHeader = "X-GitHub-Delivery";
    private const string Prefix = "sha256=";

    /// <summary>Creates the scheme with <see cref="GitHubReplayKey.DeliveryId"/>, the default.</summary>
    public GitHubScheme()
        : this(GitHubReplayKey.DeliveryId)
    {
    }

    /// <summary>Creates the scheme with the given replay key.</summary>
    public GitHubScheme(GitHubReplayKey replayKey)
    {
        ReplayKey = replayKey;
    }

    /// <summary>Gets what successful deliveries are de-duplicated by. Set at construction.</summary>
    public GitHubReplayKey ReplayKey { get; }

    public string Name => "github";

    public WebhookVerificationResult Verify(WebhookRequest request, WebhookSecretRing secrets, TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(secrets);

        var header = request.GetHeader(SignatureHeader);
        if (header is null)
        {
            return WebhookVerificationResult.Failure(WebhookFailureReason.MissingHeader, $"{SignatureHeader} is required.");
        }

        if (!header.StartsWith(Prefix, StringComparison.Ordinal) || HmacSignature.TryDecodeHex(header[Prefix.Length..]) is not { } candidate)
        {
            return WebhookVerificationResult.Failure(WebhookFailureReason.MalformedHeader, $"{SignatureHeader} must be 'sha256=<hex>'.");
        }

        return HmacSignature.MatchesAny(HmacAlgorithm.Sha256, secrets, request.Body.Span, [candidate])
            ? WebhookVerificationResult.Success(ReplayKey == GitHubReplayKey.Signature ? Convert.ToHexStringLower(candidate) : request.GetHeader(DeliveryHeader))
            : WebhookVerificationResult.Failure(WebhookFailureReason.SignatureMismatch, "Signature did not match an active secret.");
    }
}
