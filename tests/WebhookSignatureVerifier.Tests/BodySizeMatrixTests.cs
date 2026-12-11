using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public class BodySizeMatrixTests
{
    private const string TimestampText = "1800000000";
    private const string MessageId = "msg_matrix";

    private static readonly byte[] Key = "matrix-test-secret"u8.ToArray();
    private static readonly WebhookSecretRing PlainRing = WebhookSecretRing.FromUtf8("matrix-test-secret");
    private static readonly WebhookSecretRing StandardRing = WebhookSecretRing.FromStandardWebhooks("whsec_" + Convert.ToBase64String(Key));

    private static readonly string[] Schemes =
    [
        "github",
        "stripe",
        "slack",
        "standard-webhooks",
        "generic-plain",
        "generic-timestamped",
    ];

    private static readonly string[] BodyKinds = ["Empty", "OneByte", "Binary256", "Large", "MultiByteUtf8"];

    private readonly FakeTimeProvider _time = new(DateTimeOffset.FromUnixTimeSeconds(1_800_000_000));

    public static IEnumerable<object[]> Matrix()
    {
        foreach (var scheme in Schemes)
        {
            foreach (var bodyKind in BodyKinds)
            {
                yield return [scheme, bodyKind];
            }
        }
    }

    [Theory]
    [MemberData(nameof(Matrix))]
    public void Verify_ValidSignature_IsAccepted(string scheme, string bodyKind)
    {
        var body = BodyFor(bodyKind);
        var signed = Sign(scheme, body);

        var result = signed.Scheme.Verify(Request(body, signed.Headers), signed.Ring, _time);

        Assert.True(result.IsValid, result.Detail);
    }

    [Theory]
    [MemberData(nameof(Matrix))]
    public void Tampered_LastByte_Fails(string scheme, string bodyKind)
    {
        var body = BodyFor(bodyKind);
        var signed = Sign(scheme, body);

        // An empty body has no last byte, so the tamper appends one; the signature must cover that too.
        var tampered = body.Length == 0 ? [0x00] : Flip(body, body.Length - 1);
        var result = signed.Scheme.Verify(Request(tampered, signed.Headers), signed.Ring, _time);

        Assert.False(result.IsValid);
        Assert.Equal(WebhookFailureReason.SignatureMismatch, result.FailureReason);
    }

    [Theory]
    [MemberData(nameof(Matrix))]
    public void Tampered_FirstByte_Fails(string scheme, string bodyKind)
    {
        var body = BodyFor(bodyKind);
        var signed = Sign(scheme, body);

        // An empty body has no first byte, so the tamper prepends one.
        var tampered = body.Length == 0 ? [0x00] : Flip(body, 0);
        var result = signed.Scheme.Verify(Request(tampered, signed.Headers), signed.Ring, _time);

        Assert.False(result.IsValid);
        Assert.Equal(WebhookFailureReason.SignatureMismatch, result.FailureReason);
    }

    [Theory]
    [MemberData(nameof(Matrix))]
    public void Verify_BodyIsNotModified_AfterVerification(string scheme, string bodyKind)
    {
        var body = BodyFor(bodyKind);
        var original = body.ToArray();
        var signed = Sign(scheme, body);
        ReadOnlyMemory<byte> input = body;

        var result = signed.Scheme.Verify(new WebhookRequest(signed.Headers.Select(h => new KeyValuePair<string, string>(h.Name, h.Value)), input), signed.Ring, _time);

        Assert.True(result.IsValid, result.Detail);
        Assert.True(input.Span.SequenceEqual(original), "Verification modified the request body.");
    }

    private static byte[] BodyFor(string bodyKind)
    {
        switch (bodyKind)
        {
            case "Empty":
                return [];
            case "OneByte":
                return [0x00];
            case "Binary256":
                // UTF-8 BOM followed by every byte value in order, so the body includes invalid UTF-8 sequences.
                var binary = new byte[3 + 256];
                binary[0] = 0xEF;
                binary[1] = 0xBB;
                binary[2] = 0xBF;
                for (var i = 0; i < 256; i++)
                {
                    binary[3 + i] = (byte)i;
                }

                return binary;
            case "Large":
                var large = new byte[1_048_576];
                new Random(42).NextBytes(large);
                return large;
            case "MultiByteUtf8":
                return Encoding.UTF8.GetBytes("{\"name\":\"Zoë 你好 😀\"}");
            default:
                throw new ArgumentOutOfRangeException(nameof(bodyKind), bodyKind, "Unknown body kind.");
        }
    }

    private static byte[] Flip(byte[] body, int index)
    {
        var copy = (byte[])body.Clone();
        copy[index] ^= 0xFF;
        return copy;
    }

    /// <summary>Concatenates an ASCII prefix and the body into a fresh array, independently of the library's SignedPayload.</summary>
    private static byte[] WithPrefix(string prefix, byte[] body) => [.. Encoding.ASCII.GetBytes(prefix), .. body];

    private static WebhookRequest Request(byte[] body, IEnumerable<(string Name, string Value)> headers)
    {
        return new WebhookRequest(headers.Select(h => new KeyValuePair<string, string>(h.Name, h.Value)), body);
    }

    private sealed record Signed(IWebhookScheme Scheme, WebhookSecretRing Ring, (string Name, string Value)[] Headers);

    /// <summary>Builds the scheme, secret ring and headers for a body, using only BCL HMAC and the published formats.</summary>
    private static Signed Sign(string scheme, byte[] body)
    {
        switch (scheme)
        {
            case "github":
                return new Signed(
                    new GitHubScheme(),
                    PlainRing,
                    [(GitHubScheme.SignatureHeader, "sha256=" + Convert.ToHexStringLower(HMACSHA256.HashData(Key, body)))]);

            case "stripe":
            {
                var signature = Convert.ToHexStringLower(HMACSHA256.HashData(Key, WithPrefix($"{TimestampText}.", body)));
                return new Signed(
                    new StripeScheme(),
                    PlainRing,
                    [(StripeScheme.SignatureHeader, $"t={TimestampText},v1={signature}")]);
            }

            case "slack":
            {
                var signature = "v0=" + Convert.ToHexStringLower(HMACSHA256.HashData(Key, WithPrefix($"v0:{TimestampText}:", body)));
                return new Signed(
                    new SlackScheme(),
                    PlainRing,
                    [(SlackScheme.SignatureHeader, signature), (SlackScheme.TimestampHeader, TimestampText)]);
            }

            case "standard-webhooks":
            {
                var signature = "v1," + Convert.ToBase64String(HMACSHA256.HashData(Key, WithPrefix($"{MessageId}.{TimestampText}.", body)));
                return new Signed(
                    new StandardWebhooksScheme(),
                    StandardRing,
                    [
                        (StandardWebhooksScheme.IdHeader, MessageId),
                        (StandardWebhooksScheme.TimestampHeader, TimestampText),
                        (StandardWebhooksScheme.SignatureHeader, signature),
                    ]);
            }

            case "generic-plain":
                return new Signed(
                    new GenericHmacScheme(new GenericHmacOptions()),
                    PlainRing,
                    [("X-Signature", Convert.ToHexStringLower(HMACSHA256.HashData(Key, body)))]);

            case "generic-timestamped":
            {
                var signature = Convert.ToHexStringLower(HMACSHA256.HashData(Key, WithPrefix($"{TimestampText}.", body)));
                return new Signed(
                    new GenericHmacScheme(new GenericHmacOptions { TimestampHeader = "X-Ts" }),
                    PlainRing,
                    [("X-Signature", signature), ("X-Ts", TimestampText)]);
            }

            default:
                throw new ArgumentOutOfRangeException(nameof(scheme), scheme, "Unknown scheme.");
        }
    }
}
