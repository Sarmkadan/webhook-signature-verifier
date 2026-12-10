using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public class SlackSchemeTests
{
    private const string Secret = "8f742231b10e8888abcd99yyyzzz85a5";
    private const string Body = "token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&command=%2Fwebbot&text=";
    private const string Ts = "1531420618";

    private readonly SlackScheme _scheme = new();
    private readonly FakeTimeProvider _time = new(DateTimeOffset.FromUnixTimeSeconds(1531420618));

    private WebhookVerificationResult Verify(string sig, string ts = Ts, string body = Body)
    {
        var req = TestSigning.Request(body, (SlackScheme.SignatureHeader, sig), (SlackScheme.TimestampHeader, ts));
        return _scheme.Verify(req, WebhookSecretRing.FromUtf8(Secret), _time);
    }

    [Fact]
    public void Verify_Valid_Succeeds()
    {
        var result = Verify("v0=" + TestSigning.HexHmac(Secret, $"v0:{Ts}:{Body}"));
        Assert.True(result.IsValid);
        Assert.StartsWith(Ts + ":", result.MessageId, StringComparison.Ordinal);
    }

    [Fact]
    public void Verify_UppercaseHex_Succeeds()
    {
        Assert.True(Verify("v0=" + TestSigning.HexHmac(Secret, $"v0:{Ts}:{Body}").ToUpperInvariant()).IsValid);
    }

    [Fact]
    public void Verify_SignatureOverOtherTimestamp_Fails()
    {
        Assert.Equal(WebhookFailureReason.SignatureMismatch, Verify("v0=" + TestSigning.HexHmac(Secret, $"v0:1531420619:{Body}")).FailureReason);
    }

    [Fact]
    public void Verify_OldRequest_Fails()
    {
        _time.Advance(TimeSpan.FromHours(1));
        Assert.Equal(WebhookFailureReason.TimestampOutOfTolerance, Verify("v0=" + TestSigning.HexHmac(Secret, $"v0:{Ts}:{Body}")).FailureReason);
    }

    [Fact]
    public void Verify_WrongVersionPrefix_FailsWithMalformed()
    {
        Assert.Equal(WebhookFailureReason.MalformedHeader, Verify("v1=" + TestSigning.HexHmac(Secret, $"v0:{Ts}:{Body}")).FailureReason);
    }
}
