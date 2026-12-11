using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public class HeaderRobustnessTests
{
    private const string Id = "msg_robustness_0001";
    private const string Body = "{\"event\":\"ping\"}";
    private const string Ts = "1700000000";
    private const int Iterations = 200;
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);

    private static string KeyText(int index) => $"robustness-secret-{index:D2}";

    private static WebhookSecretRing Ring(int count) =>
        WebhookSecretRing.FromUtf8(Enumerable.Range(0, count).Select(KeyText).ToArray());

    private static byte[] KeyBytes(int index) => Encoding.UTF8.GetBytes(KeyText(index));

    private static WebhookRequest Request(byte[] body, params (string Name, string Value)[] headers) =>
        new(headers.Select(h => new KeyValuePair<string, string>(h.Name, h.Value)), body);

    private static byte[] Utf8(string value) => Encoding.UTF8.GetBytes(value);

    private static byte[] Concat(byte[] left, byte[] right) => [.. left, .. right];

    private static string StandardWebhooksSignature(byte[] key, string id, string ts, byte[] body) =>
        "v1," + Convert.ToBase64String(HMACSHA256.HashData(key, Concat(Utf8($"{id}.{ts}."), body)));

    private static string StripeV1(byte[] key, string ts, byte[] body) =>
        "v1=" + Convert.ToHexStringLower(HMACSHA256.HashData(key, Concat(Utf8($"{ts}."), body)));

    private static string StripeHeader(byte[] key, string ts, byte[] body) => $"t={ts}," + StripeV1(key, ts, body);

    private static string SlackSignature(byte[] key, string ts, byte[] body) =>
        "v0=" + Convert.ToHexStringLower(HMACSHA256.HashData(key, Concat(Utf8($"v0:{ts}:"), body)));

    private static string GitHubSignature(byte[] key, byte[] body) =>
        "sha256=" + Convert.ToHexStringLower(HMACSHA256.HashData(key, body));

    private static byte[] RandomBytes(Random random, int length)
    {
        var bytes = new byte[length];
        random.NextBytes(bytes);
        return bytes;
    }

    private static string RandomAlnum(Random random, int length)
    {
        const string Alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        return new string(Enumerable.Range(0, length).Select(_ => Alphabet[random.Next(Alphabet.Length)]).ToArray());
    }

    private static byte[] FlipBit(byte[] data, int index, int bit)
    {
        var copy = (byte[])data.Clone();
        copy[index] ^= (byte)(1 << bit);
        return copy;
    }

    private static WebhookVerificationResult VerifyStandardWebhooks(string signature, string ts = Ts, byte[]? body = null, string id = Id) =>
        new StandardWebhooksScheme().Verify(
            Request(body ?? Utf8(Body),
                (StandardWebhooksScheme.IdHeader, id),
                (StandardWebhooksScheme.TimestampHeader, ts),
                (StandardWebhooksScheme.SignatureHeader, signature)),
            Ring(1),
            new FakeTimeProvider(Now));

    private static WebhookVerificationResult VerifyStripe(string header, string? body = null) =>
        new StripeScheme().Verify(
            Request(Utf8(body ?? Body), (StripeScheme.SignatureHeader, header)),
            Ring(1),
            new FakeTimeProvider(Now));

    private static WebhookVerificationResult VerifySlack(string signature, string ts = Ts) =>
        new SlackScheme().Verify(
            Request(Utf8(Body),
                (SlackScheme.SignatureHeader, signature),
                (SlackScheme.TimestampHeader, ts)),
            Ring(1),
            new FakeTimeProvider(Now));

    private static WebhookVerificationResult VerifyGitHub(string signature) =>
        new GitHubScheme().Verify(
            Request(Utf8(Body), (GitHubScheme.SignatureHeader, signature)),
            Ring(1),
            new FakeTimeProvider(Now));

    [Fact]
    public void StandardWebhooks_100KbHeaderWithThousandsOfV1Entries_IsCappedAndMismatches()
    {
        var header = string.Concat(Enumerable.Repeat("v1,AAAA ", 12_800));
        Assert.True(header.Length >= 100_000);

        var result = VerifyStandardWebhooks(header);

        Assert.Equal(WebhookFailureReason.SignatureMismatch, result.FailureReason);
    }

    [Fact]
    public void StandardWebhooks_ValidSignatureWithinCandidateCap_Succeeds()
    {
        var valid = StandardWebhooksSignature(KeyBytes(0), Id, Ts, Utf8(Body));
        var header = string.Concat(Enumerable.Repeat("v1,AAAA ", HmacSignature.MaxCandidates - 1)) + valid;

        Assert.True(VerifyStandardWebhooks(header).IsValid);
    }

    [Fact]
    public void StandardWebhooks_ValidSignatureBeyondCandidateCap_IsIgnored()
    {
        var valid = StandardWebhooksSignature(KeyBytes(0), Id, Ts, Utf8(Body));
        var header = string.Concat(Enumerable.Repeat("v1,AAAA ", HmacSignature.MaxCandidates)) + valid;

        Assert.Equal(WebhookFailureReason.SignatureMismatch, VerifyStandardWebhooks(header).FailureReason);
    }

    [Fact]
    public void Stripe_100KbHeaderWithThousandsOfV1Entries_IsCappedAndMismatches()
    {
        var header = $"t={Ts}," + string.Concat(Enumerable.Repeat("v1=00,", 17_000));
        Assert.True(header.Length >= 100_000);

        Assert.Equal(WebhookFailureReason.SignatureMismatch, VerifyStripe(header).FailureReason);
    }

    [Fact]
    public void Stripe_ValidSignatureBeyondCandidateCap_IsIgnored()
    {
        var valid = StripeV1(KeyBytes(0), Ts, Utf8(Body));
        var header = $"t={Ts}," + string.Concat(Enumerable.Repeat("v1=00,", HmacSignature.MaxCandidates)) + valid;

        Assert.Equal(WebhookFailureReason.SignatureMismatch, VerifyStripe(header).FailureReason);
    }

    [Fact]
    public void Slack_100KbHexSignature_MismatchesWithoutError()
    {
        var result = VerifySlack("v0=" + string.Concat(Enumerable.Repeat("ab", 50_000)));

        Assert.Equal(WebhookFailureReason.SignatureMismatch, result.FailureReason);
    }

    [Fact]
    public void GitHub_100KbHexSignature_MismatchesWithoutError()
    {
        var result = VerifyGitHub("sha256=" + string.Concat(Enumerable.Repeat("ab", 50_000)));

        Assert.Equal(WebhookFailureReason.SignatureMismatch, result.FailureReason);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(16)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public void StandardWebhooks_WrongLengthDecodedSignature_IsSignatureMismatch(int length)
    {
        var signature = "v1," + Convert.ToBase64String(new byte[length]);

        Assert.Equal(WebhookFailureReason.SignatureMismatch, VerifyStandardWebhooks(signature).FailureReason);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(16)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public void Stripe_WrongLengthDecodedSignature_IsSignatureMismatch(int length)
    {
        var header = $"t={Ts},v1={Convert.ToHexStringLower(new byte[length])}";

        Assert.Equal(WebhookFailureReason.SignatureMismatch, VerifyStripe(header).FailureReason);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(16)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public void Slack_WrongLengthDecodedSignature_IsSignatureMismatch(int length)
    {
        Assert.Equal(WebhookFailureReason.SignatureMismatch, VerifySlack("v0=" + Convert.ToHexStringLower(new byte[length])).FailureReason);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(16)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public void GitHub_WrongLengthDecodedSignature_IsSignatureMismatch(int length)
    {
        Assert.Equal(WebhookFailureReason.SignatureMismatch, VerifyGitHub("sha256=" + Convert.ToHexStringLower(new byte[length])).FailureReason);
    }

    // Published Standard Webhooks signature; the decoding checks run before any HMAC, so the key is irrelevant here.
    private const string PublishedSignature = "g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=";

    [Fact]
    public void StandardWebhooks_UrlSafeBase64Variant_IsMalformedHeader()
    {
        var urlSafe = PublishedSignature.Replace('+', '-').Replace('/', '_');
        Assert.NotEqual(PublishedSignature, urlSafe);

        Assert.Equal(WebhookFailureReason.MalformedHeader, VerifyStandardWebhooks("v1," + urlSafe).FailureReason);
    }

    [Fact]
    public void StandardWebhooks_Base64WithoutPadding_IsMalformedHeader()
    {
        Assert.Equal(WebhookFailureReason.MalformedHeader, VerifyStandardWebhooks("v1," + PublishedSignature.TrimEnd('=')).FailureReason);
    }

    [Theory]
    [InlineData(10, "\t")]
    [InlineData(10, "\n")]
    [InlineData(10, " ")]
    public void StandardWebhooks_Base64WithInsertedWhitespace_IsMalformedHeader(int position, string whitespace)
    {
        var header = "v1," + PublishedSignature[..position] + whitespace + PublishedSignature[position..];

        Assert.Equal(WebhookFailureReason.MalformedHeader, VerifyStandardWebhooks(header).FailureReason);
    }

    [Fact]
    public void StandardWebhooks_SurroundingWhitespaceOnHeaders_IsTrimmedBeforeParsing()
    {
        var signature = StandardWebhooksSignature(KeyBytes(0), Id, Ts, Utf8(Body));

        Assert.True(VerifyStandardWebhooks(" " + signature + " ", ts: " " + Ts + "\t").IsValid);
    }

    [Theory]
    [InlineData("+1700000000")]
    [InlineData("1 700000000")]
    [InlineData("1700000000.5")]
    [InlineData("-1700000000")]
    [InlineData("1e9")]
    [InlineData("0x10")]
    public void StandardWebhooks_TimestampWithSignOrSpaceOrFraction_IsMalformedHeader(string ts)
    {
        var signature = StandardWebhooksSignature(KeyBytes(0), Id, Ts, Utf8(Body));

        Assert.Equal(WebhookFailureReason.MalformedHeader, VerifyStandardWebhooks(signature, ts: ts).FailureReason);
    }

    [Fact]
    public void Stripe_TimestampWithLeadingPlus_IsMalformedHeader()
    {
        var header = StripeHeader(KeyBytes(0), "+" + Ts, Utf8(Body));

        Assert.Equal(WebhookFailureReason.MalformedHeader, VerifyStripe(header).FailureReason);
    }

    [Fact]
    public void Stripe_TimestampWithLeadingSpaceInsideElement_IsMalformedHeader()
    {
        var header = StripeHeader(KeyBytes(0), " " + Ts, Utf8(Body));

        Assert.Equal(WebhookFailureReason.MalformedHeader, VerifyStripe(header).FailureReason);
    }

    [Fact]
    public void Slack_TimestampWithLeadingPlus_IsMalformedHeader()
    {
        var signature = SlackSignature(KeyBytes(0), "+" + Ts, Utf8(Body));

        Assert.Equal(WebhookFailureReason.MalformedHeader, VerifySlack(signature, ts: "+" + Ts).FailureReason);
    }

    [Theory]
    [InlineData("9223372036854775807")]
    [InlineData("9223372036854775808")]
    [InlineData("253402300800")]
    public void StandardWebhooks_TimestampNearLongMaxOrPastDateTimeRange_IsMalformedHeader(string ts)
    {
        var signature = StandardWebhooksSignature(KeyBytes(0), Id, ts, Utf8(Body));

        Assert.Equal(WebhookFailureReason.MalformedHeader, VerifyStandardWebhooks(signature, ts: ts).FailureReason);
    }

    [Fact]
    public void Stripe_TimestampNearLongMax_IsMalformedHeader()
    {
        var header = StripeHeader(KeyBytes(0), "9223372036854775807", Utf8(Body));

        Assert.Equal(WebhookFailureReason.MalformedHeader, VerifyStripe(header).FailureReason);
    }

    [Fact]
    public void Slack_TimestampNearLongMax_IsMalformedHeader()
    {
        var signature = SlackSignature(KeyBytes(0), "9223372036854775807", Utf8(Body));

        Assert.Equal(WebhookFailureReason.MalformedHeader, VerifySlack(signature, ts: "9223372036854775807").FailureReason);
    }

    [Fact]
    public void StandardWebhooks_TimestampZero_WithValidSignature_IsOutOfTolerance()
    {
        var signature = StandardWebhooksSignature(KeyBytes(0), Id, "0", Utf8(Body));

        Assert.Equal(WebhookFailureReason.TimestampOutOfTolerance, VerifyStandardWebhooks(signature, ts: "0").FailureReason);
    }

    [Fact]
    public void Stripe_TimestampZero_WithValidSignature_IsOutOfTolerance()
    {
        Assert.Equal(WebhookFailureReason.TimestampOutOfTolerance, VerifyStripe(StripeHeader(KeyBytes(0), "0", Utf8(Body))).FailureReason);
    }

    [Fact]
    public void Slack_TimestampZero_WithValidSignature_IsOutOfTolerance()
    {
        var signature = SlackSignature(KeyBytes(0), "0", Utf8(Body));

        Assert.Equal(WebhookFailureReason.TimestampOutOfTolerance, VerifySlack(signature, ts: "0").FailureReason);
    }

    [Fact]
    public void StandardWebhooks_LargestRepresentableTimestamp_IsOutOfTolerance()
    {
        var ts = DateTimeOffset.MaxValue.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
        var signature = StandardWebhooksSignature(KeyBytes(0), Id, ts, Utf8(Body));

        Assert.Equal(WebhookFailureReason.TimestampOutOfTolerance, VerifyStandardWebhooks(signature, ts: ts).FailureReason);
    }

    [Fact]
    public void StandardWebhooks_RingOfTenSecrets_AcceptsSignatureFromAnyMember()
    {
        var scheme = new StandardWebhooksScheme();
        var time = new FakeTimeProvider(Now);
        var ring = Ring(10);

        foreach (var index in new[] { 0, 6, 9 })
        {
            var signature = StandardWebhooksSignature(KeyBytes(index), Id, Ts, Utf8(Body));
            var request = Request(Utf8(Body),
                (StandardWebhooksScheme.IdHeader, Id),
                (StandardWebhooksScheme.TimestampHeader, Ts),
                (StandardWebhooksScheme.SignatureHeader, signature));

            Assert.True(scheme.Verify(request, ring, time).IsValid, $"secret {index} should be accepted");
        }

        var outsider = StandardWebhooksSignature(Utf8("not-in-ring"), Id, Ts, Utf8(Body));
        var outsiderRequest = Request(Utf8(Body),
            (StandardWebhooksScheme.IdHeader, Id),
            (StandardWebhooksScheme.TimestampHeader, Ts),
            (StandardWebhooksScheme.SignatureHeader, outsider));
        Assert.Equal(WebhookFailureReason.SignatureMismatch, scheme.Verify(outsiderRequest, ring, time).FailureReason);
    }

    [Fact]
    public void Stripe_RingOfTenSecrets_MatchesSecondaryCandidateFromAnyMember()
    {
        var scheme = new StripeScheme();
        var time = new FakeTimeProvider(Now);
        var ring = Ring(10);

        var header = $"t={Ts},v1=00,{StripeV1(KeyBytes(9), Ts, Utf8(Body))}";
        var result = scheme.Verify(Request(Utf8(Body), (StripeScheme.SignatureHeader, header)), ring, time);

        Assert.True(result.IsValid);
        Assert.Equal($"{Ts}:{Convert.ToHexStringLower(HMACSHA256.HashData(KeyBytes(9), Concat(Utf8($"{Ts}."), Utf8(Body))))}", result.MessageId);
    }

    [Fact]
    public void Slack_RingOfTenSecrets_AcceptsSignatureFromAnyMember()
    {
        var time = new FakeTimeProvider(Now);
        var ring = Ring(10);

        var signature = SlackSignature(KeyBytes(7), Ts, Utf8(Body));
        Assert.True(new SlackScheme().Verify(
            Request(Utf8(Body), (SlackScheme.SignatureHeader, signature), (SlackScheme.TimestampHeader, Ts)),
            ring,
            time).IsValid);
    }

    [Fact]
    public void GitHub_RingOfTenSecrets_AcceptsSignatureFromAnyMember()
    {
        var time = new FakeTimeProvider(Now);
        var ring = Ring(10);

        var signature = GitHubSignature(KeyBytes(4), Utf8(Body));
        Assert.True(new GitHubScheme().Verify(
            Request(Utf8(Body), (GitHubScheme.SignatureHeader, signature)),
            ring,
            time).IsValid);
    }

    [Fact]
    public void StandardWebhooks_RandomInputs_SingleBitFlipInSignedIdOrBody_IsSignatureMismatch()
    {
        var random = new Random(612);
        var scheme = new StandardWebhooksScheme();
        var ring = Ring(1);
        var key = KeyBytes(0);

        for (var i = 0; i < Iterations; i++)
        {
            var body = RandomBytes(random, random.Next(1, 512));
            var id = RandomAlnum(random, random.Next(8, 40));
            var ts = (Now.ToUnixTimeSeconds() - random.Next(0, 290)).ToString(CultureInfo.InvariantCulture);
            var signature = StandardWebhooksSignature(key, id, ts, body);
            var time = new FakeTimeProvider(Now);

            Assert.True(scheme.Verify(Request(body, (StandardWebhooksScheme.IdHeader, id), (StandardWebhooksScheme.TimestampHeader, ts), (StandardWebhooksScheme.SignatureHeader, signature)), ring, time).IsValid);

            var tamperedId = id;
            var tamperedBody = body;
            if (random.Next(2) == 0)
            {
                var position = random.Next(id.Length);
                tamperedId = id.Remove(position, 1).Insert(position, ((char)(id[position] ^ (1 << random.Next(7)))).ToString());
            }
            else
            {
                tamperedBody = FlipBit(body, random.Next(body.Length), random.Next(8));
            }

            var tampered = Request(tamperedBody, (StandardWebhooksScheme.IdHeader, tamperedId), (StandardWebhooksScheme.TimestampHeader, ts), (StandardWebhooksScheme.SignatureHeader, signature));
            Assert.Equal(WebhookFailureReason.SignatureMismatch, scheme.Verify(tampered, ring, time).FailureReason);
        }
    }

    [Fact]
    public void Stripe_RandomInputs_SingleBitFlipInSignedBody_IsSignatureMismatch()
    {
        var random = new Random(613);
        var scheme = new StripeScheme();
        var ring = Ring(1);
        var key = KeyBytes(0);

        for (var i = 0; i < Iterations; i++)
        {
            var body = RandomBytes(random, random.Next(1, 512));
            var ts = (Now.ToUnixTimeSeconds() - random.Next(0, 290)).ToString(CultureInfo.InvariantCulture);
            var header = StripeHeader(key, ts, body);
            var time = new FakeTimeProvider(Now);

            Assert.True(scheme.Verify(Request(body, (StripeScheme.SignatureHeader, header)), ring, time).IsValid);

            var tampered = FlipBit(body, random.Next(body.Length), random.Next(8));
            Assert.Equal(WebhookFailureReason.SignatureMismatch, scheme.Verify(Request(tampered, (StripeScheme.SignatureHeader, header)), ring, time).FailureReason);
        }
    }

    [Fact]
    public void Slack_RandomInputs_SingleBitFlipInSignedBody_IsSignatureMismatch()
    {
        var random = new Random(614);
        var scheme = new SlackScheme();
        var ring = Ring(1);
        var key = KeyBytes(0);

        for (var i = 0; i < Iterations; i++)
        {
            var body = RandomBytes(random, random.Next(1, 512));
            var ts = (Now.ToUnixTimeSeconds() - random.Next(0, 290)).ToString(CultureInfo.InvariantCulture);
            var signature = SlackSignature(key, ts, body);
            var time = new FakeTimeProvider(Now);

            Assert.True(scheme.Verify(Request(body, (SlackScheme.SignatureHeader, signature), (SlackScheme.TimestampHeader, ts)), ring, time).IsValid);

            var tampered = FlipBit(body, random.Next(body.Length), random.Next(8));
            Assert.Equal(WebhookFailureReason.SignatureMismatch, scheme.Verify(Request(tampered, (SlackScheme.SignatureHeader, signature), (SlackScheme.TimestampHeader, ts)), ring, time).FailureReason);
        }
    }

    [Fact]
    public void GitHub_RandomInputs_SingleBitFlipInSignedBody_IsSignatureMismatch()
    {
        var random = new Random(615);
        var scheme = new GitHubScheme();
        var ring = Ring(1);
        var key = KeyBytes(0);

        for (var i = 0; i < Iterations; i++)
        {
            var body = RandomBytes(random, random.Next(1, 512));
            var signature = GitHubSignature(key, body);
            var time = new FakeTimeProvider(Now);

            Assert.True(scheme.Verify(Request(body, (GitHubScheme.SignatureHeader, signature)), ring, time).IsValid);

            var tampered = FlipBit(body, random.Next(body.Length), random.Next(8));
            Assert.Equal(WebhookFailureReason.SignatureMismatch, scheme.Verify(Request(tampered, (GitHubScheme.SignatureHeader, signature)), ring, time).FailureReason);
        }
    }
}

public class HmacSignatureHelperTests
{
    [Theory]
    [InlineData("0", 0L)]
    [InlineData("1700000000", 1_700_000_000L)]
    [InlineData("253402300799", 253_402_300_799L)]
    public void TryParseUnixSeconds_PlainDigits_Parses(string value, long expectedSeconds)
    {
        Assert.True(HmacSignature.TryParseUnixSeconds(value, out var timestamp));
        Assert.Equal(expectedSeconds, timestamp.ToUnixTimeSeconds());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("+1")]
    [InlineData("-1")]
    [InlineData(" 1")]
    [InlineData("1 ")]
    [InlineData("1.0")]
    [InlineData("1e3")]
    [InlineData("253402300800")]
    [InlineData("9223372036854775807")]
    [InlineData("9223372036854775808")]
    public void TryParseUnixSeconds_SignedSpacedFractionalOrOutOfRange_Rejects(string? value)
    {
        Assert.False(HmacSignature.TryParseUnixSeconds(value, out _));
    }

    [Theory]
    [InlineData("A")]
    [InlineData("AA")]
    [InlineData("AAA")]
    [InlineData("AAAAA")]
    [InlineData("AAAAAA")]
    [InlineData("AAAAAAA")]
    public void TryDecodeBase64_LengthNotMultipleOfFour_ReturnsNull(string value)
    {
        Assert.Null(HmacSignature.TryDecodeBase64(value));
    }

    [Fact]
    public void TryDecodeBase64_WrongLengthCanonicalInput_DecodesToThatLength()
    {
        var decoded = HmacSignature.TryDecodeBase64(Convert.ToBase64String(new byte[16]));

        Assert.NotNull(decoded);
        Assert.Equal(16, decoded.Length);
    }

    [Fact]
    public void FindMatch_RingOfTenSecrets_ReturnsCandidateProducedByLaterSecret()
    {
        var ring = WebhookSecretRing.FromUtf8(Enumerable.Range(0, 10).Select(i => $"helper-secret-{i:D2}").ToArray());
        var payload = Encoding.UTF8.GetBytes("payload");
        var expectedFromSeventh = HMACSHA256.HashData(Encoding.UTF8.GetBytes("helper-secret-07"), payload);

        var match = HmacSignature.FindMatch(HmacAlgorithm.Sha256, ring, payload, [new byte[32], expectedFromSeventh]);

        Assert.Equal(expectedFromSeventh, match);
    }

    [Fact]
    public void MatchesAny_CandidateOfWrongLength_ReturnsFalseWithoutThrowing()
    {
        var ring = WebhookSecretRing.FromUtf8("helper-secret");

        Assert.False(HmacSignature.MatchesAny(HmacAlgorithm.Sha256, ring, Encoding.UTF8.GetBytes("payload"), [new byte[16]]));
    }
}
