using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public class GenericHmacMatrixTests
{
    private const long NowUnix = 1_800_000_000;
    private static readonly int[] BodyLengths = [0, 1, 31, 64, 4096];

    private readonly FakeTimeProvider _time = new(DateTimeOffset.FromUnixTimeSeconds(NowUnix));

    public static IEnumerable<object?[]> Combinations()
    {
        // (timestamp header, separator): null header = no timestamp; the separator is unused in that mode.
        (string? Header, string Separator)[] timestampModes = [(null, "."), ("X-Ts", "."), ("X-Ts", "")];
        foreach (var algorithm in new[] { HmacAlgorithm.Sha256, HmacAlgorithm.Sha512, HmacAlgorithm.Sha1 })
        {
            foreach (var encoding in new[] { SignatureEncoding.Hex, SignatureEncoding.Base64 })
            {
                foreach (var prefix in new[] { "", "sha=", "v1," })
                {
                    foreach (var (header, separator) in timestampModes)
                    {
                        yield return [algorithm, encoding, prefix, header, separator];
                    }
                }
            }
        }
    }

    [Theory]
    [MemberData(nameof(Combinations))]
    public void RoundTrip_AllCombinations(HmacAlgorithm algorithm, SignatureEncoding encoding, string prefix, string? tsHeader, string separator)
    {
        var rng = new Random(12345);
        var key = new byte[32];
        rng.NextBytes(key);

        var scheme = new GenericHmacScheme(new GenericHmacOptions
        {
            SignaturePrefix = prefix,
            Encoding = encoding,
            Algorithm = algorithm,
            TimestampHeader = tsHeader,
            TimestampSeparator = separator,
        });
        var ring = new WebhookSecretRing([key]);
        var ts = NowUnix.ToString(CultureInfo.InvariantCulture);
        var head = tsHeader is null ? Array.Empty<byte>() : Encoding.UTF8.GetBytes(ts + separator);
        var expectedTimestamp = tsHeader is null ? (DateTimeOffset?)null : DateTimeOffset.FromUnixTimeSeconds(NowUnix);

        foreach (var length in BodyLengths)
        {
            var body = new byte[length];
            rng.NextBytes(body);

            var payload = new byte[head.Length + body.Length];
            head.CopyTo(payload, 0);
            body.CopyTo(payload, head.Length);
            var signature = prefix + Encode(encoding, Reference(algorithm, key, payload));

            var result = scheme.Verify(Request(signature, tsHeader, ts, body), ring, _time);
            Assert.True(result.IsValid, $"length {length}: {result.Detail}");
            Assert.Equal(expectedTimestamp, result.Timestamp);

            // An empty body has no bit to flip; the round trip above already covers it.
            if (length == 0)
            {
                continue;
            }

            var tampered = (byte[])body.Clone();
            var index = rng.Next(length);
            var bit = rng.Next(8);
            tampered[index] ^= (byte)(1 << bit);

            var tamperedResult = scheme.Verify(Request(signature, tsHeader, ts, tampered), ring, _time);
            Assert.False(tamperedResult.IsValid, $"length {length}, bit {index}:{bit} flipped");
            Assert.Equal(WebhookFailureReason.SignatureMismatch, tamperedResult.FailureReason);
        }
    }

    [Fact]
    public void Verify_PrefixMismatch_IsMalformedAndNamesHeader()
    {
        var scheme = new GenericHmacScheme(new GenericHmacOptions { SignaturePrefix = "sha256=" });
#pragma warning disable CA5350 // Only the header text matters here; the mismatch is detected before any MAC check.
        var sig = "sha1=" + Convert.ToHexStringLower(HMACSHA1.HashData("k"u8, "body"u8));
#pragma warning restore CA5350

        var result = scheme.Verify(TestSigning.Request("body", ("X-Signature", sig)), WebhookSecretRing.FromUtf8("k"), _time);

        Assert.False(result.IsValid);
        Assert.Equal(WebhookFailureReason.MalformedHeader, result.FailureReason);
        Assert.NotNull(result.Detail);
        Assert.Contains("X-Signature", result.Detail);
    }

    [Theory]
    [InlineData(SignatureEncoding.Hex, "zz")]
    [InlineData(SignatureEncoding.Hex, "abc")]
    [InlineData(SignatureEncoding.Hex, "")]
    [InlineData(SignatureEncoding.Base64, "***")]
    [InlineData(SignatureEncoding.Base64, "=")]
    public void Verify_UndecodableSignature_IsMalformed(SignatureEncoding encoding, string encoded)
    {
        var scheme = new GenericHmacScheme(new GenericHmacOptions { SignaturePrefix = "sha=", Encoding = encoding });

        var result = scheme.Verify(TestSigning.Request("body", ("X-Signature", "sha=" + encoded)), WebhookSecretRing.FromUtf8("k"), _time);

        Assert.False(result.IsValid);
        Assert.Equal(WebhookFailureReason.MalformedHeader, result.FailureReason);
    }

    [Fact]
    public void Verify_TruncatedSignature_IsMismatchNotException()
    {
        var scheme = new GenericHmacScheme(new GenericHmacOptions());
        var mac = HMACSHA256.HashData("k"u8, "body"u8);
        var truncated = Convert.ToHexStringLower(mac.AsSpan(0, 16));

        var result = scheme.Verify(TestSigning.Request("body", ("X-Signature", truncated)), WebhookSecretRing.FromUtf8("k"), _time);

        Assert.False(result.IsValid);
        Assert.Equal(WebhookFailureReason.SignatureMismatch, result.FailureReason);
    }

    [Fact]
    public void Verify_IdHeaderConfiguredButAbsent_MessageIdNull()
    {
        var scheme = new GenericHmacScheme(new GenericHmacOptions { IdHeader = "X-Id" });
        var req = TestSigning.Request("body", ("X-Signature", TestSigning.HexHmac("k", "body")));

        var result = scheme.Verify(req, WebhookSecretRing.FromUtf8("k"), _time);

        Assert.True(result.IsValid);
        Assert.Null(result.MessageId);
    }

    [Fact]
    public void Verify_NoIdHeaderConfigured_MessageIdNull()
    {
        var scheme = new GenericHmacScheme(new GenericHmacOptions());
        var req = TestSigning.Request("body", ("X-Signature", TestSigning.HexHmac("k", "body")));

        var result = scheme.Verify(req, WebhookSecretRing.FromUtf8("k"), _time);

        Assert.True(result.IsValid);
        Assert.Null(result.MessageId);
    }

    [Fact]
    public void Verify_SecondSecretInRing_Accepted()
    {
        var scheme = new GenericHmacScheme(new GenericHmacOptions());
        var req = TestSigning.Request("body", ("X-Signature", TestSigning.HexHmac("new", "body")));

        Assert.True(scheme.Verify(req, WebhookSecretRing.FromUtf8("old", "new"), _time).IsValid);
    }

    private static byte[] Reference(HmacAlgorithm algorithm, byte[] key, byte[] data)
    {
        return algorithm switch
        {
            HmacAlgorithm.Sha256 => HMACSHA256.HashData(key, data),
            HmacAlgorithm.Sha512 => HMACSHA512.HashData(key, data),
#pragma warning disable CA5350 // Reference for the SHA-1 row of the matrix; the scheme under test accepts SHA-1 too.
            HmacAlgorithm.Sha1 => HMACSHA1.HashData(key, data),
#pragma warning restore CA5350
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
        };
    }

    private static string Encode(SignatureEncoding encoding, byte[] mac)
    {
        return encoding == SignatureEncoding.Hex ? Convert.ToHexStringLower(mac) : Convert.ToBase64String(mac);
    }

    private static WebhookRequest Request(string signature, string? tsHeader, string ts, byte[] body)
    {
        var headers = new List<KeyValuePair<string, string>> { new("X-Signature", signature) };
        if (tsHeader is not null)
        {
            headers.Add(new(tsHeader, ts));
        }

        return new WebhookRequest(headers, body);
    }
}
