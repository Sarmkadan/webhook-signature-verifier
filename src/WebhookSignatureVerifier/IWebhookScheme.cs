namespace WebhookSignatureVerifier;

/// <summary>A signature format for inbound webhooks.</summary>
public interface IWebhookScheme
{
    /// <summary>Gets the registry name, for example <c>github</c>.</summary>
    string Name { get; }

    /// <summary>
    /// Verifies the signature and timestamp. Replay detection is handled separately by <see cref="WebhookVerifier"/>
    /// using <see cref="WebhookVerificationResult.MessageId"/>.
    /// </summary>
    WebhookVerificationResult Verify(WebhookRequest request, WebhookSecretRing secrets, TimeProvider timeProvider);
}
