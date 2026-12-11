using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public class GitHubSchemeTests
{
    // Published example from GitHub's "Validating webhook deliveries" documentation.
    private const string Secret = "It's a Secret to Everybody";
    private const string Payload = "Hello, World!";
    private const string Signature = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";

    private readonly GitHubScheme _scheme = new();
    private readonly FakeTimeProvider _time = new();

    [Fact]
    public void Verify_PublishedVector_Succeeds()
    {
        var request = TestSigning.Request(Payload, (GitHubScheme.SignatureHeader, Signature), (GitHubScheme.DeliveryHeader, "d-1"));
        var result = _scheme.Verify(request, WebhookSecretRing.FromUtf8(Secret), _time);
        Assert.True(result.IsValid);
        Assert.Equal("d-1", result.MessageId);
    }

    [Fact]
    public void Verify_DefaultReplayKey_MessageIdIsDeliveryHeader()
    {
        var request = TestSigning.Request(Payload, (GitHubScheme.SignatureHeader, Signature), (GitHubScheme.DeliveryHeader, "d-1"));
        var result = new GitHubScheme(GitHubReplayKey.DeliveryId).Verify(request, WebhookSecretRing.FromUtf8(Secret), _time);
        Assert.Equal("d-1", result.MessageId);
    }

    [Fact]
    public void Verify_SignatureReplayKey_MessageIdIsLowercaseSignatureHex()
    {
        var scheme = new GitHubScheme(GitHubReplayKey.Signature);
        var upper = "sha256=" + Signature["sha256=".Length..].ToUpperInvariant();
        var request = TestSigning.Request(Payload, (GitHubScheme.SignatureHeader, upper), (GitHubScheme.DeliveryHeader, "d-1"));
        var result = scheme.Verify(request, WebhookSecretRing.FromUtf8(Secret), _time);
        Assert.True(result.IsValid);
        Assert.Equal("757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17", result.MessageId);
    }

    [Fact]
    public void Verify_HeaderNameIsCaseInsensitive()
    {
        var request = TestSigning.Request(Payload, ("x-hub-signature-256", Signature));
        Assert.True(_scheme.Verify(request, WebhookSecretRing.FromUtf8(Secret), _time).IsValid);
    }

    [Fact]
    public void Verify_TamperedBody_FailsWithMismatch()
    {
        var request = TestSigning.Request(Payload + " ", (GitHubScheme.SignatureHeader, Signature));
        var result = _scheme.Verify(request, WebhookSecretRing.FromUtf8(Secret), _time);
        Assert.Equal(WebhookFailureReason.SignatureMismatch, result.FailureReason);
    }

    [Fact]
    public void Verify_RotatedRing_AcceptsOldSecret()
    {
        var request = TestSigning.Request(Payload, (GitHubScheme.SignatureHeader, Signature));
        var ring = WebhookSecretRing.FromUtf8("new-secret", Secret);
        Assert.True(_scheme.Verify(request, ring, _time).IsValid);
    }

    [Theory]
    [InlineData("757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17")]
    [InlineData("sha1=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17")]
    [InlineData("sha256=zz")]
    [InlineData("sha256=abc")]
    public void Verify_MalformedHeader_FailsWithMalformed(string header)
    {
        var request = TestSigning.Request(Payload, (GitHubScheme.SignatureHeader, header));
        Assert.Equal(WebhookFailureReason.MalformedHeader, _scheme.Verify(request, WebhookSecretRing.FromUtf8(Secret), _time).FailureReason);
    }

    [Fact]
    public void Verify_MissingHeader_FailsWithMissing()
    {
        var result = _scheme.Verify(TestSigning.Request(Payload), WebhookSecretRing.FromUtf8(Secret), _time);
        Assert.Equal(WebhookFailureReason.MissingHeader, result.FailureReason);
    }
}
