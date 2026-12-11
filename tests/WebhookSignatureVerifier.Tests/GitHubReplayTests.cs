using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Caching;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public class GitHubReplayTests
{
    private const string Secret = "s";
    private const string Body = "{}";

    private readonly FakeTimeProvider _time = new();

    private WebhookVerifier Create(GitHubReplayKey key)
    {
        var options = new WebhookVerificationOptions().AddGitHub(key, Secret);
        return new WebhookVerifier(options, new InMemoryReplayCache(_time), _time);
    }

    private static WebhookRequest Signed(string? delivery)
    {
        var signature = "sha256=" + TestSigning.HexHmac(Secret, Body);
        return delivery is null
            ? TestSigning.Request(Body, (GitHubScheme.SignatureHeader, signature))
            : TestSigning.Request(Body, (GitHubScheme.SignatureHeader, signature), (GitHubScheme.DeliveryHeader, delivery));
    }

    [Fact]
    public async Task SignatureKey_SameBodyNewDeliveryId_Replayed()
    {
        var verifier = Create(GitHubReplayKey.Signature);
        Assert.True((await verifier.VerifyAsync("github", Signed("a"))).IsValid);
        Assert.Equal(WebhookFailureReason.Replayed, (await verifier.VerifyAsync("github", Signed("b"))).FailureReason);
    }

    [Fact]
    public async Task SignatureKey_DeliveryHeaderRemoved_Replayed()
    {
        var verifier = Create(GitHubReplayKey.Signature);
        Assert.True((await verifier.VerifyAsync("github", Signed("a"))).IsValid);
        Assert.Equal(WebhookFailureReason.Replayed, (await verifier.VerifyAsync("github", Signed(null))).FailureReason);
    }

    [Fact]
    public async Task DeliveryIdKey_NewDeliveryId_Accepted()
    {
        // Documents the default: the unsigned delivery id is the key, so a fresh id bypasses the cache.
        var verifier = Create(GitHubReplayKey.DeliveryId);
        Assert.True((await verifier.VerifyAsync("github", Signed("a"))).IsValid);
        Assert.True((await verifier.VerifyAsync("github", Signed("b"))).IsValid);
    }
}
