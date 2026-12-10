using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public class StandardWebhooksSchemeTests
{
    // Published example from the Standard Webhooks specification and reference libraries.
    private const string Secret = "whsec_" + "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
    private const string Id = "msg_p5jXN8AQM9LWM0D4loKWxJek";
    private const string Timestamp = "1614265330";
    private const string Payload = "{\"test\": 2432232314}";
    private const string Signature = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=";

    private readonly StandardWebhooksScheme _scheme = new();
    private readonly FakeTimeProvider _time = new(DateTimeOffset.FromUnixTimeSeconds(1614265330));

    private static WebhookRequest Request(string signature, string ts = Timestamp, string body = Payload)
    {
        return TestSigning.Request(body,
            (StandardWebhooksScheme.IdHeader, Id),
            (StandardWebhooksScheme.TimestampHeader, ts),
            (StandardWebhooksScheme.SignatureHeader, signature));
    }

    [Fact]
    public void Verify_PublishedVector_Succeeds()
    {
        var result = _scheme.Verify(Request(Signature), WebhookSecretRing.FromStandardWebhooks(Secret), _time);
        Assert.True(result.IsValid);
        Assert.Equal(Id, result.MessageId);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1614265330), result.Timestamp);
    }

    [Fact]
    public void Verify_MultipleSignaturesWithUnknownVersions_MatchesAny()
    {
        var header = "v1a,AAAA v1,Zm9vYmFyYmF6 " + Signature;
        Assert.True(_scheme.Verify(Request(header), WebhookSecretRing.FromStandardWebhooks(Secret), _time).IsValid);
    }

    [Fact]
    public void Verify_OutsideTolerance_Fails()
    {
        _time.Advance(TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1));
        var result = _scheme.Verify(Request(Signature), WebhookSecretRing.FromStandardWebhooks(Secret), _time);
        Assert.Equal(WebhookFailureReason.TimestampOutOfTolerance, result.FailureReason);
    }

    [Fact]
    public void Verify_FutureTimestampWithinTolerance_Succeeds()
    {
        var time = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(1614265330 - 299));
        Assert.True(_scheme.Verify(Request(Signature), WebhookSecretRing.FromStandardWebhooks(Secret), time).IsValid);
    }

    [Fact]
    public void Verify_WrongSecret_Fails()
    {
        var result = _scheme.Verify(Request(Signature), WebhookSecretRing.FromStandardWebhooks("whsec_" + Convert.ToBase64String(new byte[24])), _time);
        Assert.Equal(WebhookFailureReason.SignatureMismatch, result.FailureReason);
    }

    [Theory]
    [InlineData("abc")]
    [InlineData("-5")]
    [InlineData("1614265330.5")]
    [InlineData("99999999999999999999")]
    public void Verify_BadTimestamp_FailsWithMalformed(string ts)
    {
        Assert.Equal(WebhookFailureReason.MalformedHeader, _scheme.Verify(Request(Signature, ts), WebhookSecretRing.FromStandardWebhooks(Secret), _time).FailureReason);
    }

    [Fact]
    public void Verify_OnlyAsymmetricSignature_FailsWithMalformed()
    {
        Assert.Equal(WebhookFailureReason.MalformedHeader, _scheme.Verify(Request("v1a,AAAA"), WebhookSecretRing.FromStandardWebhooks(Secret), _time).FailureReason);
    }
}
