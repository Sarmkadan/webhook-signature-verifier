using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public class SlackSchemeTests
{
    private const string Secret = "8f742231b10e8888abcd99yyyzzz85a5";
    private const string Body = "token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&command=%2Fwebbot&text=";
    private const string Ts = "1531420618";

    // Published example from Slack's "Verifying requests from Slack" documentation.
    private const string DocumentedBody = "token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&team_domain=testteamnow&channel_id=G8PSS9T3V&channel_name=foobar&user_id=U2CERLKJA&user_name=roadrunner&command=%2Fwebhook-collect&text=&response_url=https%3A%2F%2Fhooks.slack.com%2Fcommands%2FT1DC2JH3J%2F397700885554%2F96rGlfmibIGlgcZRskXaIFfN&trigger_id=398738663015.47445629121.803a0bc887a14d10d2c447fce8b6703c";
    private const string DocumentedSignature = "v0=a2114d57b48eac39b9ad189dd8316235a7b4a8d21a10bd27519666489c69b503";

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
    public void Verify_DocumentedVector_Succeeds()
    {
        var time = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(1531420618));
        var request = TestSigning.Request(DocumentedBody, (SlackScheme.SignatureHeader, DocumentedSignature), (SlackScheme.TimestampHeader, Ts));
        var result = _scheme.Verify(request, WebhookSecretRing.FromUtf8(Secret), time);
        Assert.True(result.IsValid);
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
