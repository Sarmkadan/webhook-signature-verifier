using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Caching;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

[CollectionDefinition("culture", DisableParallelization = true)]
public sealed class CultureCollectionDefinition { }

[Collection("culture")]
public class CultureInvarianceTests
{
    private const string Secret = "s";
    private const string Body = "{}";

    private readonly CultureInfo _startCulture;

    public CultureInvarianceTests()
    {
        _startCulture = CultureInfo.CurrentCulture;
    }

    public static TheoryData<string> Cultures => new() { "tr-TR", "ar-SA", "de-DE", "fa-IR" };

    private static void WithCulture(string name, Action body)
    {
        var previousCulture = CultureInfo.CurrentCulture;
        var previousUiCulture = CultureInfo.CurrentUICulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(name);
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo(name);
            body();
        }
        finally
        {
            CultureInfo.CurrentCulture = previousCulture;
            CultureInfo.CurrentUICulture = previousUiCulture;
        }
    }

    [Theory]
    [MemberData(nameof(Cultures))]
    public void SchemeLookup_IsOrdinalIgnoreCase(string culture)
    {
        WithCulture(culture, () =>
        {
            var time = new FakeTimeProvider();
            var options = new WebhookVerificationOptions().AddGitHub(Secret);
            var verifier = new WebhookVerifier(options, new InMemoryReplayCache(time), time);
            var signature = "sha256=" + TestSigning.HexHmac(Secret, Body);

            var upper = verifier.VerifyAsync("GITHUB", TestSigning.Request(Body,
                (GitHubScheme.SignatureHeader, signature), (GitHubScheme.DeliveryHeader, "d-1")))
                .AsTask().GetAwaiter().GetResult();
            var mixed = verifier.VerifyAsync("Github", TestSigning.Request(Body,
                (GitHubScheme.SignatureHeader, signature), (GitHubScheme.DeliveryHeader, "d-2")))
                .AsTask().GetAwaiter().GetResult();

            Assert.True(upper.IsValid);
            Assert.True(mixed.IsValid);
        });
    }

    [Theory]
    [MemberData(nameof(Cultures))]
    public void HeaderLookup_UpperCaseNameWithI_Found(string culture)
    {
        WithCulture(culture, () =>
        {
            var time = new FakeTimeProvider();
            var options = new WebhookVerificationOptions().AddGitHub(Secret);
            var verifier = new WebhookVerifier(options, new InMemoryReplayCache(time), time);
            var signature = "sha256=" + TestSigning.HexHmac(Secret, Body);

            var result = verifier.VerifyAsync("github", TestSigning.Request(Body,
                ("X-HUB-SIGNATURE-256", signature), ("x-github-delivery", "delivery-7")))
                .AsTask().GetAwaiter().GetResult();

            Assert.True(result.IsValid);
            Assert.Equal("delivery-7", result.MessageId);
        });
    }

    [Theory]
    [MemberData(nameof(Cultures))]
    public void ToleranceDetail_IsCultureInvariant(string culture)
    {
        WithCulture(culture, () =>
        {
            const string ts = "1531420618";
            var time = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(1531420618 + 3600));
            var request = TestSigning.Request(Body,
                (SlackScheme.SignatureHeader, "v0=" + new string('0', 64)),
                (SlackScheme.TimestampHeader, ts));

            var result = new SlackScheme().Verify(request, WebhookSecretRing.FromUtf8(Secret), time);

            Assert.Equal(WebhookFailureReason.TimestampOutOfTolerance, result.FailureReason);
            Assert.Equal("Timestamp is 3600s away from now; tolerance is 300s.", result.Detail);
        });
    }

    [Theory]
    [MemberData(nameof(Cultures))]
    public void SlackMessageId_LowercasedInvariantly(string culture)
    {
        WithCulture(culture, () =>
        {
            const string ts = "1531420618";
            var time = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(1531420618));
            var lowerHex = TestSigning.HexHmac(Secret, $"v0:{ts}:{Body}");
            var request = TestSigning.Request(Body,
                (SlackScheme.SignatureHeader, "v0=" + lowerHex.ToUpperInvariant()),
                (SlackScheme.TimestampHeader, ts));

            var result = new SlackScheme().Verify(request, WebhookSecretRing.FromUtf8(Secret), time);

            Assert.True(result.IsValid);
            Assert.Equal($"{ts}:{lowerHex}", result.MessageId);
        });
    }

    [Theory]
    [MemberData(nameof(Cultures))]
    public void Timestamp_NonAsciiDigits_Malformed(string culture)
    {
        WithCulture(culture, () =>
        {
            var time = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(1614265330));
            var request = TestSigning.Request("{\"test\": 2432232314}",
                (StandardWebhooksScheme.IdHeader, "msg_p5jXN8AQM9LWM0D4loKWxJek"),
                (StandardWebhooksScheme.TimestampHeader, "١٦١٤٢٦٥٣٣٠"),
                (StandardWebhooksScheme.SignatureHeader, "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="));

            var result = new StandardWebhooksScheme().Verify(request, WebhookSecretRing.FromUtf8(Secret), time);

            Assert.Equal(WebhookFailureReason.MalformedHeader, result.FailureReason);
        });
    }

    [Theory]
    [MemberData(nameof(Cultures))]
    public void Signature_FullWidthHex_Malformed(string culture)
    {
        WithCulture(culture, () =>
        {
            var time = new FakeTimeProvider();
            var fullWidth = string.Concat(Enumerable.Repeat("ａｂ", 32));
            var request = TestSigning.Request(Body, (GitHubScheme.SignatureHeader, "sha256=" + fullWidth));

            var result = new GitHubScheme().Verify(request, WebhookSecretRing.FromUtf8(Secret), time);

            Assert.Equal(WebhookFailureReason.MalformedHeader, result.FailureReason);
        });
    }

    [Fact]
    public void StandardWebhooks_NonAsciiMessageId_SignedAsUtf8()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1700000000);
        var time = new FakeTimeProvider(now);
        var ts = now.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
        const string id = "msg_żółć";
        const string body = "{\"ok\":true}";
        var key = Enumerable.Range(1, 24).Select(i => (byte)i).ToArray();

        var prefix = Encoding.UTF8.GetBytes($"{id}.{ts}.");
        var bodyBytes = Encoding.UTF8.GetBytes(body);
        var signed = prefix.Concat(bodyBytes).ToArray();
        var signature = "v1," + Convert.ToBase64String(HMACSHA256.HashData(key, signed));

        var request = TestSigning.Request(body,
            (StandardWebhooksScheme.IdHeader, id),
            (StandardWebhooksScheme.TimestampHeader, ts),
            (StandardWebhooksScheme.SignatureHeader, signature));

        var result = new StandardWebhooksScheme().Verify(request, new WebhookSecretRing(new[] { key }), time);

        Assert.True(result.IsValid);
        Assert.Equal(id, result.MessageId);
    }

    [Fact]
    public void CurrentCulture_IsRestoredAfterEachTest()
    {
        Assert.Equal(_startCulture, CultureInfo.CurrentCulture);
    }
}
