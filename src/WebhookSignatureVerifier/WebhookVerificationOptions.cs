using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier;

/// <summary>Scheme registrations and limits for <see cref="WebhookVerifier"/>.</summary>
public sealed class WebhookVerificationOptions
{
    internal Dictionary<string, (IWebhookScheme Scheme, WebhookSecretRing Secrets)> Registrations { get; } = new(StringComparer.OrdinalIgnoreCase);

    private long _maxBodyBytes = 1024 * 1024;
    private TimeSpan _replayWindow = TimeSpan.FromMinutes(15);

    /// <summary>
    /// Gets or sets the largest accepted body, in bytes. Must be between 1 and <see cref="int.MaxValue"/>; default 1 MiB.
    /// Larger bodies are rejected with <see cref="WebhookFailureReason.BodyTooLarge"/>.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is outside 1 to <see cref="int.MaxValue"/>.</exception>
    public long MaxBodyBytes
    {
        get => _maxBodyBytes;
        set => _maxBodyBytes = value is >= 1 and <= int.MaxValue
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "MaxBodyBytes must be between 1 and int.MaxValue (2147483647).");
    }

    /// <summary>
    /// Gets or sets the minimum time accepted delivery ids are remembered. Must be greater than zero and at most 30 days; default 15 minutes.
    /// For schemes with a signed timestamp (<see cref="ITimestampToleranceScheme"/>) an id is kept at least until its timestamp leaves tolerance,
    /// so this value only matters for schemes without one (GitHub, generic without <c>TimestampHeader</c>).
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is zero, negative, or longer than 30 days.</exception>
    public TimeSpan ReplayWindow
    {
        get => _replayWindow;
        set => _replayWindow = value > TimeSpan.Zero && value <= TimeSpan.FromDays(30)
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "ReplayWindow must be greater than zero and at most 30 days.");
    }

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
