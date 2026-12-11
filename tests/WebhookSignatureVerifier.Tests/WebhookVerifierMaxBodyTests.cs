using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Caching;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public class WebhookVerifierMaxBodyTests
{
    private readonly FakeTimeProvider _time = new();

    private WebhookVerifier Create(long maxBodyBytes)
    {
        var options = new WebhookVerificationOptions { MaxBodyBytes = maxBodyBytes }.AddGitHub("s");
        return new WebhookVerifier(options, new InMemoryReplayCache(_time), _time);
    }

    private static WebhookRequest Signed(string body, string delivery) =>
        TestSigning.Request(body, (GitHubScheme.SignatureHeader, "sha256=" + TestSigning.HexHmac("s", body)), (GitHubScheme.DeliveryHeader, delivery));

    [Fact]
    public async Task VerifyAsync_BodyOverLimit_ReturnsBodyTooLarge()
    {
        var verifier = Create(maxBodyBytes: 10);

        var result = await verifier.VerifyAsync("github", Signed("01234567890", "d1"));

        Assert.False(result.IsValid);
        Assert.Equal(WebhookFailureReason.BodyTooLarge, result.FailureReason);
    }

    [Fact]
    public async Task VerifyAsync_BodyExactlyAtLimit_IsAccepted()
    {
        var verifier = Create(maxBodyBytes: 10);

        var result = await verifier.VerifyAsync("github", Signed("0123456789", "d1"));

        Assert.True(result.IsValid);
    }

    [Fact]
    public async Task VerifyAsync_OversizedBody_DoesNotConsumeDeliveryId()
    {
        var verifier = Create(maxBodyBytes: 10);

        Assert.Equal(WebhookFailureReason.BodyTooLarge, (await verifier.VerifyAsync("github", Signed("01234567890", "d1"))).FailureReason);
        Assert.True((await verifier.VerifyAsync("github", Signed("{}", "d1"))).IsValid);
    }
}
