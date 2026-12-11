using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public class StrictBase64Tests
{
    [Fact]
    public void TryDecodeBase64_CanonicalInput_Decodes()
    {
        Assert.Equal(new byte[] { 0xDE, 0xAD, 0xBE, 0xEF }, HmacSignature.TryDecodeBase64("3q2+7w=="));
    }

    [Theory]
    [InlineData("3q2+7w=")]     // misplaced/short padding
    [InlineData("3q2+ 7w==")]   // embedded space
    [InlineData("3q2+7w==\n")]  // trailing newline
    [InlineData("3q2+7x==")]    // non-zero trailing bits
    [InlineData("3q2-7w==")]    // url-safe character
    [InlineData("")]
    public void TryDecodeBase64_NonCanonicalInput_ReturnsNull(string value)
    {
        Assert.Null(HmacSignature.TryDecodeBase64(value));
    }

    [Fact]
    public void TryDecodeBase64_InputOverLengthLimit_ReturnsNull()
    {
        var value = new string('A', 4100);
        Assert.Null(HmacSignature.TryDecodeBase64(value));
    }

    [Fact]
    public void StandardWebhooks_SignatureWithInsertedSpace_FailsAsMalformedHeader()
    {
        const string secret = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
        const string id = "msg_p5jXN8AQM9LWM0D4loKWxJek";
        const string ts = "1614265330";
        const string body = "{\"test\": 2432232314}";
        const string signature = "g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=";

        // The signature itself is correct; a space inserted after the 9th character splits the entry.
        var header = "v1," + signature[..9] + " " + signature[9..];
        var request = TestSigning.Request(body,
            (StandardWebhooksScheme.IdHeader, id),
            (StandardWebhooksScheme.TimestampHeader, ts),
            (StandardWebhooksScheme.SignatureHeader, header));
        var time = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(1614265330));

        var result = new StandardWebhooksScheme().Verify(request, WebhookSecretRing.FromStandardWebhooks(secret), time);

        Assert.False(result.IsValid);
        Assert.Equal(WebhookFailureReason.MalformedHeader, result.FailureReason);
    }
}
