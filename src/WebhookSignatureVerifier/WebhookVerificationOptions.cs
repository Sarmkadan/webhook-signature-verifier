using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier;

/// <summary>Scheme registrations and limits for <see cref="WebhookVerifier"/>.</summary>
public sealed class WebhookVerificationOptions
{
    internal Dictionary<string, (IWebhookScheme Scheme, WebhookSecretRing Secrets)> Registrations { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Gets or sets the largest accepted body, in bytes. Default 1 MiB.</summary>
    public long MaxBodyBytes { get; set; } = 1024 * 1024;

    /// <summary>
    /// Gets or sets the minimum time accepted delivery ids are remembered. For schemes with a signed timestamp
    /// (<see cref="ITimestampToleranceScheme"/>) an id is kept at least until its timestamp leaves tolerance,
    /// so this value only matters for schemes without one (GitHub, generic without <c>TimestampHeader</c>).
    /// </summary>
    public TimeSpan ReplayWindow { get; set; } = TimeSpan.FromMinutes(15);

    public bool EnableReplayProtection { get; set; } = true;

    public WebhookVerificationOptions AddScheme(IWebhookScheme scheme, WebhookSecretRing secrets)
    {
        ArgumentNullException.ThrowIfNull(scheme);
        ArgumentNullException.ThrowIfNull(secrets);
        if (!Registrations.TryAdd(scheme.Name, (scheme, secrets)))
        {
            throw new InvalidOperationException($"A webhook scheme named '{scheme.Name}' is already registered.");
        }

        return this;
    }

    public WebhookVerificationOptions AddGitHub(params string[] secrets) => AddGitHub(GitHubReplayKey.DeliveryId, secrets);

    public WebhookVerificationOptions AddGitHub(GitHubReplayKey replayKey, params string[] secrets) => AddScheme(new GitHubScheme(replayKey), WebhookSecretRing.FromUtf8(secrets));

    public WebhookVerificationOptions AddStripe(params string[] secrets) => AddScheme(new StripeScheme(), WebhookSecretRing.FromUtf8(secrets));

    public WebhookVerificationOptions AddSlack(params string[] secrets) => AddScheme(new SlackScheme(), WebhookSecretRing.FromUtf8(secrets));

    public WebhookVerificationOptions AddStandardWebhooks(params string[] secrets) => AddScheme(new StandardWebhooksScheme(), WebhookSecretRing.FromStandardWebhooks(secrets));

    public WebhookVerificationOptions AddGenericHmac(GenericHmacOptions options, params string[] secrets) => AddScheme(new GenericHmacScheme(options), WebhookSecretRing.FromUtf8(secrets));
}
