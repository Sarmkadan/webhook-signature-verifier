using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public class OptionValidationTests
{
    private const string Secret = "s";
    private const string Body = "body";
    private const long Ts = 1531420618;

    private static object CreateScheme(Type type, TimeSpan tolerance) => type.Name switch
    {
        nameof(SlackScheme) => new SlackScheme(tolerance),
        nameof(StripeScheme) => new StripeScheme(tolerance),
        nameof(StandardWebhooksScheme) => new StandardWebhooksScheme(tolerance),
        _ => throw new ArgumentException($"Unknown scheme type {type}.", nameof(type)),
    };

    [Theory]
    [InlineData(typeof(SlackScheme))]
    [InlineData(typeof(StripeScheme))]
    [InlineData(typeof(StandardWebhooksScheme))]
    public void SchemeCtor_NegativeTolerance_Throws(Type type)
    {
        var ex = Assert.Throws<ArgumentOutOfRangeException>(() => CreateScheme(type, TimeSpan.FromSeconds(-1)));
        Assert.Equal("tolerance", ex.ParamName);
    }

    [Theory]
    [InlineData(typeof(SlackScheme))]
    [InlineData(typeof(StripeScheme))]
    [InlineData(typeof(StandardWebhooksScheme))]
    public void SchemeCtor_ToleranceAboveOneDay_Throws(Type type)
    {
        var ex = Assert.Throws<ArgumentOutOfRangeException>(() => CreateScheme(type, TimeSpan.FromHours(25)));
        Assert.Equal("tolerance", ex.ParamName);
    }

    [Fact]
    public void SchemeCtor_ZeroTolerance_Allowed()
    {
        var time = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(Ts));
        var scheme = new SlackScheme(TimeSpan.Zero);
        var secrets = WebhookSecretRing.FromUtf8(Secret);
        var sig = "v0=" + TestSigning.HexHmac(Secret, $"v0:{Ts}:{Body}");
        var request = TestSigning.Request(Body, (SlackScheme.SignatureHeader, sig), (SlackScheme.TimestampHeader, Ts.ToString(System.Globalization.CultureInfo.InvariantCulture)));

        Assert.True(scheme.Verify(request, secrets, time).IsValid);

        time.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(WebhookFailureReason.TimestampOutOfTolerance, scheme.Verify(request, secrets, time).FailureReason);
    }

    [Theory]
    [InlineData(0L)]
    [InlineData(-1L)]
    [InlineData((long)int.MaxValue + 1)]
    public void MaxBodyBytes_Invalid_Throws(long value)
    {
        var options = new WebhookVerificationOptions();
        Assert.Throws<ArgumentOutOfRangeException>(() => options.MaxBodyBytes = value);
    }

    public static TheoryData<TimeSpan> InvalidReplayWindows => new()
    {
        TimeSpan.Zero,
        TimeSpan.FromMinutes(-1),
        TimeSpan.MaxValue,
        TimeSpan.FromDays(31),
    };

    [Theory]
    [MemberData(nameof(InvalidReplayWindows))]
    public void ReplayWindow_Invalid_Throws(TimeSpan value)
    {
        var options = new WebhookVerificationOptions();
        Assert.Throws<ArgumentOutOfRangeException>(() => options.ReplayWindow = value);
    }

    [Fact]
    public void Defaults_AreValid()
    {
        var options = new WebhookVerificationOptions();
        Assert.Equal(1048576, options.MaxBodyBytes);
        Assert.Equal(TimeSpan.FromMinutes(15), options.ReplayWindow);

        options.MaxBodyBytes = 64;
        options.ReplayWindow = TimeSpan.FromMinutes(1);
        Assert.Equal(64, options.MaxBodyBytes);
        Assert.Equal(TimeSpan.FromMinutes(1), options.ReplayWindow);
    }
}
