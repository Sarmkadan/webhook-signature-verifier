using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public class GenericHmacSchemeTests
{
    private readonly FakeTimeProvider _time = new(DateTimeOffset.FromUnixTimeSeconds(1_800_000_000));

    [Fact]
    public void Verify_Base64Sha512WithPrefix_Succeeds()
    {
        var scheme = new GenericHmacScheme(new GenericHmacOptions
        {
            Name = "shop",
            SignatureHeader = "X-Shop-Hmac",
            SignaturePrefix = "sig=",
            Encoding = SignatureEncoding.Base64,
            Algorithm = HmacAlgorithm.Sha512,
            IdHeader = "X-Shop-Id",
        });
        var sig = Convert.ToBase64String(HMACSHA512.HashData("k"u8, "payload"u8));
        var result = scheme.Verify(TestSigning.Request("payload", ("X-Shop-Hmac", "sig=" + sig), ("X-Shop-Id", "42")), WebhookSecretRing.FromUtf8("k"), _time);
        Assert.True(result.IsValid);
        Assert.Equal("42", result.MessageId);
    }

    [Fact]
    public void Verify_WithTimestampHeader_SignsTimestampAndChecksSkew()
    {
        var scheme = new GenericHmacScheme(new GenericHmacOptions { TimestampHeader = "X-Ts", TimestampSeparator = ":" });
        var sig = TestSigning.HexHmac("k", "1800000000:body");
        var req = TestSigning.Request("body", ("X-Signature", sig), ("X-Ts", "1800000000"));
        Assert.True(scheme.Verify(req, WebhookSecretRing.FromUtf8("k"), _time).IsValid);

        _time.Advance(TimeSpan.FromMinutes(10));
        Assert.Equal(WebhookFailureReason.TimestampOutOfTolerance, scheme.Verify(req, WebhookSecretRing.FromUtf8("k"), _time).FailureReason);
    }

    [Fact]
    public void Verify_BinaryBody_IsSignedByteForByte()
    {
        var body = new byte[] { 0xFF, 0x00, 0xC3, 0x28 }; // not valid UTF-8
        var sig = Convert.ToHexString(HMACSHA256.HashData(Encoding.UTF8.GetBytes("k"), body));
        var req = new WebhookRequest([new("X-Signature", sig)], body);
        Assert.True(new GenericHmacScheme(new GenericHmacOptions()).Verify(req, WebhookSecretRing.FromUtf8("k"), _time).IsValid);
    }

    [Fact]
    public void Verify_MissingTimestampHeader_FailsWithMissing()
    {
        var scheme = new GenericHmacScheme(new GenericHmacOptions { TimestampHeader = "X-Ts" });
        var req = TestSigning.Request("body", ("X-Signature", TestSigning.HexHmac("k", "body")));
        Assert.Equal(WebhookFailureReason.MissingHeader, scheme.Verify(req, WebhookSecretRing.FromUtf8("k"), _time).FailureReason);
    }
}
