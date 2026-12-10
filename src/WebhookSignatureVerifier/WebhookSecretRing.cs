using System.Text;

namespace WebhookSignatureVerifier;

/// <summary>
/// A set of currently accepted secrets. During key rotation both the old and new secret are active;
/// a signature matching any of them is accepted.
/// </summary>
public sealed class WebhookSecretRing
{
    private readonly List<byte[]> _secrets;

    public WebhookSecretRing(IEnumerable<byte[]> secrets)
    {
        ArgumentNullException.ThrowIfNull(secrets);
        _secrets = [];
        foreach (var secret in secrets)
        {
            if (secret is null || secret.Length == 0)
            {
                throw new ArgumentException("Secrets must be non-empty.", nameof(secrets));
            }

            _secrets.Add((byte[])secret.Clone());
        }

        if (_secrets.Count == 0)
        {
            throw new ArgumentException("At least one secret is required.", nameof(secrets));
        }
    }

    /// <summary>Gets the number of active secrets.</summary>
    public int Count => _secrets.Count;

    internal IReadOnlyList<byte[]> Secrets => _secrets;

    /// <summary>Builds a ring from UTF-8 string secrets (GitHub, Stripe, Slack, generic HMAC).</summary>
    public static WebhookSecretRing FromUtf8(params string[] secrets)
    {
        ArgumentNullException.ThrowIfNull(secrets);
        return new WebhookSecretRing(secrets.Select(s =>
        {
            ArgumentException.ThrowIfNullOrEmpty(s, nameof(secrets));
            return Encoding.UTF8.GetBytes(s);
        }));
    }

    /// <summary>
    /// Builds a ring from Standard Webhooks secrets: base64 with an optional <c>whsec_</c> prefix.
    /// </summary>
    public static WebhookSecretRing FromStandardWebhooks(params string[] secrets)
    {
        ArgumentNullException.ThrowIfNull(secrets);
        return new WebhookSecretRing(secrets.Select(s =>
        {
            ArgumentException.ThrowIfNullOrEmpty(s, nameof(secrets));
            var raw = s.StartsWith("whsec_", StringComparison.Ordinal) ? s["whsec_".Length..] : s;
            try
            {
                return Convert.FromBase64String(raw);
            }
            catch (FormatException ex)
            {
                throw new ArgumentException("Standard Webhooks secret is not valid base64.", nameof(secrets), ex);
            }
        }));
    }
}
