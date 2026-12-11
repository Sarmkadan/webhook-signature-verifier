using System.Globalization;
using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Caching;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public class ReplayExpiryTests
{
    private const long Start = 1_700_000_000;
    private readonly FakeTimeProvider _time = new(DateTimeOffset.FromUnixTimeSeconds(Start));

    private WebhookVerifier Create(SlackScheme scheme)
    {
        var options = new WebhookVerificationOptions().AddScheme(scheme, WebhookSecretRing.FromUtf8("s"));
        return new WebhookVerifier(options, new InMemoryReplayCache(_time), _time);
    }

    private static WebhookRequest Signed(long timestamp, string body = "{}")
    {
        return TestSigning.Request(
            body,
            (SlackScheme.SignatureHeader, "v0=" + TestSigning.HexHmac("s", $"v0:{timestamp}:{body}")),
            (SlackScheme.TimestampHeader, timestamp.ToString(CultureInfo.InvariantCulture)));
    }

    [Fact]
    public async Task LongTolerance_ReplayAfterReplayWindow_StillRejected()
    {
        var verifier = Create(new SlackScheme(TimeSpan.FromHours(1)));
        var request = Signed(Start);

        Assert.True((await verifier.VerifyAsync("slack", request)).IsValid);

        _time.Advance(TimeSpan.FromMinutes(20));
        Assert.Equal(WebhookFailureReason.Replayed, (await verifier.VerifyAsync("slack", request)).FailureReason);
    }

    [Fact]
    public async Task FutureTimestamp_IdKeptUntilTimestampLeavesTolerance()
    {
        var verifier = Create(new SlackScheme(TimeSpan.FromHours(1)));
        var request = Signed(Start + (long)TimeSpan.FromMinutes(50).TotalSeconds);

        Assert.True((await verifier.VerifyAsync("slack", request)).IsValid);

        _time.Advance(TimeSpan.FromMinutes(100));
        Assert.Equal(WebhookFailureReason.Replayed, (await verifier.VerifyAsync("slack", request)).FailureReason);

        _time.Advance(TimeSpan.FromMinutes(15));
        Assert.Equal(WebhookFailureReason.TimestampOutOfTolerance, (await verifier.VerifyAsync("slack", request)).FailureReason);
    }

    [Fact]
    public async Task DefaultTolerance_StillUsesReplayWindow()
    {
        var verifier = Create(new SlackScheme());
        var request = Signed(Start);

        Assert.True((await verifier.VerifyAsync("slack", request)).IsValid);

        _time.Advance(TimeSpan.FromMinutes(4));
        Assert.Equal(WebhookFailureReason.Replayed, (await verifier.VerifyAsync("slack", request)).FailureReason);
    }
}
