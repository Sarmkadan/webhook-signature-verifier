using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public class WebhookRequestTests
{
    private static readonly KeyValuePair<string, string>[] NoHeaders = [];

    [Fact]
    public void GetHeader_IsCaseInsensitive()
    {
        var request = new WebhookRequest([new("X-Hub-Signature-256", "sig")], default);

        Assert.Equal("sig", request.GetHeader("x-hub-signature-256"));
        Assert.Equal("sig", request.GetHeader("X-HUB-SIGNATURE-256"));
    }

    [Fact]
    public void GetHeader_TrimsSurroundingWhitespace()
    {
        var request = new WebhookRequest([new("X-A", "  abc \t")], default);

        Assert.Equal("abc", request.GetHeader("X-A"));
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("\t")]
    public void GetHeader_BlankValue_ReturnsNull(string value)
    {
        var request = new WebhookRequest([new("X-A", value)], default);

        Assert.Null(request.GetHeader("X-A"));
    }

    [Fact]
    public void GetHeader_Absent_ReturnsNull()
    {
        var request = new WebhookRequest(NoHeaders, default);

        Assert.Null(request.GetHeader("X-Missing"));
    }

    [Fact]
    public void Ctor_DuplicateNamesDifferingByCase_LastWins()
    {
        var request = new WebhookRequest([new("X-A", "1"), new("x-a", "2")], default);

        Assert.Equal("2", request.GetHeader("X-A"));
    }

    [Fact]
    public void Ctor_NullHeaders_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new WebhookRequest(null!, default));
    }

    [Fact]
    public void Ctor_NullHeaderValue_TreatedAsAbsent()
    {
        var request = new WebhookRequest([new("X-A", null!)], default);

        Assert.Null(request.GetHeader("X-A"));
    }

    [Fact]
    public void Body_EmptyMemory_Allowed()
    {
        var request = new WebhookRequest(NoHeaders, default(ReadOnlyMemory<byte>));

        Assert.Equal(0, request.Body.Length);
    }

    [Fact]
    public void Body_PreservesBytesExactly()
    {
        byte[] bytes = [0xFF, 0x00, 0x0D, 0x0A, 0xC3, 0x28];
        var request = new WebhookRequest(NoHeaders, bytes);

        Assert.Equal(bytes, request.Body.ToArray());
    }

    [Fact]
    public void Slack_TimestampHeaderWithPadding_VerifiesAgainstTrimmedValue()
    {
        const string Body = "body";
        var time = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(1_700_000_000));
        var request = TestSigning.Request(
            Body,
            (SlackScheme.SignatureHeader, "v0=" + TestSigning.HexHmac("s", "v0:1700000000:body")),
            (SlackScheme.TimestampHeader, " 1700000000 "));

        var result = new SlackScheme().Verify(request, WebhookSecretRing.FromUtf8("s"), time);

        Assert.True(result.IsValid);
    }

    [Fact]
    public void GitHub_BlankSignatureHeader_ReportedAsMissing()
    {
        var time = new FakeTimeProvider();
        var request = TestSigning.Request("payload", (GitHubScheme.SignatureHeader, "   "));

        var result = new GitHubScheme().Verify(request, WebhookSecretRing.FromUtf8("s"), time);

        Assert.Equal(WebhookFailureReason.MissingHeader, result.FailureReason);
    }
}
