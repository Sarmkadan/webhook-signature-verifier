namespace WebhookSignatureVerifier.Tests;

public class WebhookSecretRingTests
{
    [Fact]
    public void Constructor_Empty_Throws()
    {
        Assert.Throws<ArgumentException>(() => new WebhookSecretRing([]));
        Assert.Throws<ArgumentException>(() => new WebhookSecretRing([[]]));
    }

    [Fact]
    public void Constructor_CopiesSecrets()
    {
        var secret = new byte[] { 1, 2, 3 };
        var ring = new WebhookSecretRing([secret]);
        secret[0] = 9;
        Assert.Equal(1, ring.Secrets[0][0]);
    }

    [Fact]
    public void FromStandardWebhooks_AcceptsPrefixedAndBare()
    {
        var ring = WebhookSecretRing.FromStandardWebhooks("whsec_AQID", "BAUG");
        Assert.Equal(2, ring.Count);
        Assert.Equal(new byte[] { 1, 2, 3 }, ring.Secrets[0]);
    }

    [Fact]
    public void FromStandardWebhooks_InvalidBase64_Throws()
    {
        Assert.Throws<ArgumentException>(() => WebhookSecretRing.FromStandardWebhooks("whsec_!!!"));
    }
}
