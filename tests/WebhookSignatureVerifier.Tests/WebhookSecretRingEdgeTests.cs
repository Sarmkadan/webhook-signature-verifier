using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public class WebhookSecretRingEdgeTests
{
    // Published example from GitHub's "Validating webhook deliveries" documentation.
    private const string GitHubSecret = "It's a Secret to Everybody";
    private const string GitHubPayload = "Hello, World!";
    private const string GitHubSignature = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";

    private readonly GitHubScheme _scheme = new();
    private readonly FakeTimeProvider _time = new();

    [Fact]
    public void FromUtf8_MultiByteSecret_UsesUtf8Bytes()
    {
        const string payload = "{\"event\":\"ping\"}";
        var signature = "sha256=" + TestSigning.HexHmac("pässwörd", payload);
        var request = TestSigning.Request(payload, (GitHubScheme.SignatureHeader, signature));

        var ring = WebhookSecretRing.FromUtf8("pässwörd");

        Assert.Equal(Encoding.UTF8.GetBytes("pässwörd"), ring.Secrets[0]);
        Assert.True(_scheme.Verify(request, ring, _time).IsValid);
    }

    [Fact]
    public void FromUtf8_EmojiSecret_UsesUtf8Bytes()
    {
        const string secret = "🔑 whsec 🔒";
        const string payload = "{\"event\":\"ping\"}";
        var signature = "sha256=" + TestSigning.HexHmac(secret, payload);
        var request = TestSigning.Request(payload, (GitHubScheme.SignatureHeader, signature));

        var ring = WebhookSecretRing.FromUtf8(secret);

        Assert.Equal(Encoding.UTF8.GetByteCount(secret), ring.Secrets[0].Length);
        Assert.True(_scheme.Verify(request, ring, _time).IsValid);
    }

    [Fact]
    public void FromUtf8_NullElement_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => WebhookSecretRing.FromUtf8("a", null!));
    }

    [Fact]
    public void FromUtf8_NullArray_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => WebhookSecretRing.FromUtf8((string[])null!));
    }

    [Fact]
    public void FromUtf8_WhitespaceOnlySecret_IsAccepted()
    {
        // " " is non-empty, so only the empty-string check applies and the ring accepts it.
        var ring = WebhookSecretRing.FromUtf8(" ");

        Assert.Equal(1, ring.Count);
        Assert.Equal(new byte[] { 0x20 }, ring.Secrets[0]);
    }

    [Fact]
    public void FromUtf8_TrailingNewlineSecret_IsDifferentFromTrimmed()
    {
        // Environment variables often carry a trailing newline; it is part of the key, so the signature fails.
        var signature = "sha256=" + TestSigning.HexHmac("secret", GitHubPayload);
        var request = TestSigning.Request(GitHubPayload, (GitHubScheme.SignatureHeader, signature));

        var withNewline = WebhookSecretRing.FromUtf8("secret\n");

        Assert.Equal(WebhookFailureReason.SignatureMismatch, _scheme.Verify(request, withNewline, _time).FailureReason);
        Assert.True(_scheme.Verify(request, WebhookSecretRing.FromUtf8("secret"), _time).IsValid);
    }

    [Fact]
    public void Ring_DuplicateSecrets_CountIsTwo_AndVerifies()
    {
        var request = TestSigning.Request(GitHubPayload, (GitHubScheme.SignatureHeader, GitHubSignature));

        var ring = WebhookSecretRing.FromUtf8(GitHubSecret, GitHubSecret);

        Assert.Equal(2, ring.Count);
        Assert.True(_scheme.Verify(request, ring, _time).IsValid);
    }

    [Fact]
    public void Ring_MutatingSourceArrayAfterConstruction_DoesNotChangeVerification()
    {
        var key = Encoding.UTF8.GetBytes(GitHubSecret);
        var request = TestSigning.Request(GitHubPayload, (GitHubScheme.SignatureHeader, GitHubSignature));
        var ring = new WebhookSecretRing([key]);

        Assert.True(_scheme.Verify(request, ring, _time).IsValid);

        Array.Clear(key);

        Assert.True(_scheme.Verify(request, ring, _time).IsValid);
    }

    [Fact]
    public void Ring_NullElementInEnumerable_Throws()
    {
        Assert.Throws<ArgumentException>(() => new WebhookSecretRing(new byte[][] { null! }));
    }

    [Fact]
    public void FromStandardWebhooks_OnlyPrefix_Throws()
    {
        // "whsec_" strips to "", which decodes to zero bytes; the ring rejects empty secrets.
        Assert.Throws<ArgumentException>(() => WebhookSecretRing.FromStandardWebhooks("whsec_"));
    }

    [Fact]
    public void FromStandardWebhooks_DoublePrefix_Throws()
    {
        // Only one prefix is stripped; the remaining "whsec_..." contains '_', which is not base64.
        var ex = Assert.Throws<ArgumentException>(() =>
            WebhookSecretRing.FromStandardWebhooks("whsec_whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"));

        Assert.IsType<FormatException>(ex.InnerException);
    }

    [Fact]
    public void FromStandardWebhooks_UrlSafeBase64_Throws()
    {
        // "-_8=" is the URL-safe form of bytes FB FF; standard base64 "+/8=" would decode.
        var ex = Assert.Throws<ArgumentException>(() => WebhookSecretRing.FromStandardWebhooks("whsec_-_8="));

        Assert.IsType<FormatException>(ex.InnerException);
    }

    [Fact]
    public void FromStandardWebhooks_UnpaddedBase64_Throws()
    {
        var ex = Assert.Throws<ArgumentException>(() => WebhookSecretRing.FromStandardWebhooks("whsec_AQI"));

        Assert.IsType<FormatException>(ex.InnerException);
    }

    [Fact]
    public void FromStandardWebhooks_WhitespaceInsideBase64_IsAccepted()
    {
        // Convert.FromBase64String skips embedded whitespace, so a line-wrapped secret decodes to the same bytes.
        var ring = WebhookSecretRing.FromStandardWebhooks("whsec_AQ ID\n");

        Assert.Equal(new byte[] { 1, 2, 3 }, ring.Secrets[0]);
    }

    [Fact]
    public void FromStandardWebhooks_ExceptionDoesNotContainSecret()
    {
        const string supplied = "whsec_!!SECRETMARKER7Q!!";

        var ex = Assert.Throws<ArgumentException>(() => WebhookSecretRing.FromStandardWebhooks(supplied));

        Assert.DoesNotContain("SECRETMARKER7Q", ex.Message);
        Assert.DoesNotContain("SECRETMARKER7Q", ex.InnerException?.Message ?? string.Empty);
        Assert.DoesNotContain("SECRETMARKER7Q", ex.ToString());
    }

    [Fact]
    public void FromStandardWebhooks_PublishedSecret_DecodesTo24Bytes()
    {
        var ring = WebhookSecretRing.FromStandardWebhooks("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw");

        Assert.Equal(24, ring.Secrets[0].Length);
    }
}
