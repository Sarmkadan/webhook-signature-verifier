using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Caching;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public class WebhookVerifierTests
{
    private readonly FakeTimeProvider _time = new();

    private WebhookVerifier Create(bool replay = true)
    {
        var options = new WebhookVerificationOptions { EnableReplayProtection = replay }.AddGitHub("s");
        return new WebhookVerifier(options, new InMemoryReplayCache(_time), _time);
    }

    private static WebhookRequest Signed(string delivery = "d1") =>
        TestSigning.Request("{}", (GitHubScheme.SignatureHeader, "sha256=" + TestSigning.HexHmac("s", "{}")), (GitHubScheme.DeliveryHeader, delivery));

    [Fact]
    public async Task VerifyAsync_ReplayedDelivery_Rejected()
    {
        var verifier = Create();
        Assert.True((await verifier.VerifyAsync("github", Signed())).IsValid);
        Assert.Equal(WebhookFailureReason.Replayed, (await verifier.VerifyAsync("github", Signed())).FailureReason);
        Assert.True((await verifier.VerifyAsync("GitHub", Signed("d2"))).IsValid);
    }

    [Fact]
    public async Task VerifyAsync_StripeReorderedV1_IsReplayed()
    {
        // During secret rotation Stripe sends one v1 per active secret, in no guaranteed order.
        const string body = "{}";
        const long ts = 1700000000;
        _time.SetUtcNow(DateTimeOffset.FromUnixTimeSeconds(ts));
        var oldSig = TestSigning.HexHmac("old", $"{ts}.{body}");
        var newSig = TestSigning.HexHmac("new", $"{ts}.{body}");
        var options = new WebhookVerificationOptions().AddScheme(new StripeScheme(), WebhookSecretRing.FromUtf8("old", "new"));
        var verifier = new WebhookVerifier(options, new InMemoryReplayCache(_time), _time);

        var original = TestSigning.Request(body, (StripeScheme.SignatureHeader, $"t={ts},v1={oldSig},v1={newSig}"));
        var reordered = TestSigning.Request(body, (StripeScheme.SignatureHeader, $"t={ts},v1={newSig},v1={oldSig}"));

        Assert.True((await verifier.VerifyAsync("stripe", original)).IsValid);
        Assert.Equal(WebhookFailureReason.Replayed, (await verifier.VerifyAsync("stripe", reordered)).FailureReason);
    }

    [Fact]
    public async Task VerifyAsync_ReplayProtectionDisabled_AcceptsRepeat()
    {
        var verifier = Create(replay: false);
        Assert.True((await verifier.VerifyAsync("github", Signed())).IsValid);
        Assert.True((await verifier.VerifyAsync("github", Signed())).IsValid);
    }

    [Fact]
    public async Task VerifyAsync_InvalidSignature_DoesNotConsumeDeliveryId()
    {
        var verifier = Create();
        var forged = TestSigning.Request("{}", (GitHubScheme.SignatureHeader, "sha256=" + TestSigning.HexHmac("wrong", "{}")), (GitHubScheme.DeliveryHeader, "d1"));
        Assert.False((await verifier.VerifyAsync("github", forged)).IsValid);
        Assert.True((await verifier.VerifyAsync("github", Signed())).IsValid);
    }

    [Fact]
    public async Task VerifyAsync_UnknownScheme_Fails()
    {
        Assert.Equal(WebhookFailureReason.UnknownScheme, (await Create().VerifyAsync("nope", Signed())).FailureReason);
    }

    [Fact]
    public void AddScheme_Duplicate_Throws()
    {
        Assert.Throws<InvalidOperationException>(() => new WebhookVerificationOptions().AddGitHub("a").AddGitHub("b"));
    }
}
