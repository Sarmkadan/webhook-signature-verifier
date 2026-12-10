namespace WebhookSignatureVerifier.Schemes;

/// <summary>GitHub <c>X-Hub-Signature-256: sha256=&lt;hex&gt;</c> over the raw body.</summary>
public sealed class GitHubScheme : IWebhookScheme
{
    public const string SignatureHeader = "X-Hub-Signature-256";
    public const string DeliveryHeader = "X-GitHub-Delivery";
    private const string Prefix = "sha256=";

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
            ? WebhookVerificationResult.Success(request.GetHeader(DeliveryHeader))
            : WebhookVerificationResult.Failure(WebhookFailureReason.SignatureMismatch, "Signature did not match an active secret.");
    }
}
