using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public class StripeSchemeTests
{
    private const string Secret = "whsec_" + "test_secret";
    private const string Payload = "{\"id\":\"evt_test_webhook\",\"object\":\"event\"}";
    private const long Ts = 1700000000;

    private readonly StripeScheme _scheme = new();
    private readonly FakeTimeProvider _time = new(DateTimeOffset.FromUnixTimeSeconds(Ts + 10));

    // Stripe's docs show signature headers without a secret or payload, so no published vector exists; signatures are computed here.
    private static string Sig(string secret = Secret, long ts = Ts, string body = Payload) => TestSigning.HexHmac(secret, $"{ts}.{body}");

    private WebhookVerificationResult Verify(string header, string body = Payload)
    {
        return _scheme.Verify(TestSigning.Request(body, (StripeScheme.SignatureHeader, header)), WebhookSecretRing.FromUtf8(Secret), _time);
    }

    [Fact]
    public void Verify_ValidHeader_Succeeds()
    {
        var result = Verify($"t={Ts},v1={Sig()}");
        Assert.True(result.IsValid);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(Ts), result.Timestamp);
    }

    [Fact]
    public void Verify_ExtraV0AndSecondV1_Succeeds()
    {
        Assert.True(Verify($"t={Ts}, v0=deadbeef, v1={Sig("other")}, v1={Sig()}").IsValid);
    }

    [Fact]
    public void Verify_TimestampSwapped_Fails()
    {
        Assert.Equal(WebhookFailureReason.SignatureMismatch, Verify($"t={Ts + 1},v1={Sig()}").FailureReason);
    }

    [Fact]
    public void Verify_Expired_Fails()
    {
        _time.Advance(TimeSpan.FromMinutes(6));
        Assert.Equal(WebhookFailureReason.TimestampOutOfTolerance, Verify($"t={Ts},v1={Sig()}").FailureReason);
    }

    [Theory]
    [InlineData("v1=abcd")]
    [InlineData("t=1700000000")]
    [InlineData("t=1700000000,t=1700000001,v1=abcd")]
    [InlineData("garbage")]
    public void Verify_MalformedHeader_FailsWithMalformed(string header)
    {
        Assert.Equal(WebhookFailureReason.MalformedHeader, Verify(header).FailureReason);
    }
}
