using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public class HmacAlgorithmVectorTests
{
    private static readonly byte[] Rfc4231Case1Key = Enumerable.Repeat((byte)0x0b, 20).ToArray();
    private static readonly byte[] Rfc4231Case1Data = "Hi There"u8.ToArray();
    private static readonly byte[] JefeKey = "Jefe"u8.ToArray();
    private static readonly byte[] WhatDoYaData = "what do ya want for nothing?"u8.ToArray();

    [Fact]
    public void Compute_Rfc4231Case1_Sha256()
    {
        var mac = HmacSignature.Compute(HmacAlgorithm.Sha256, Rfc4231Case1Key, Rfc4231Case1Data);

        Assert.Equal("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", Convert.ToHexStringLower(mac));
    }

    [Fact]
    public void Compute_Rfc4231Case1_Sha512()
    {
        var mac = HmacSignature.Compute(HmacAlgorithm.Sha512, Rfc4231Case1Key, Rfc4231Case1Data);

        Assert.Equal(
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
            Convert.ToHexStringLower(mac));
    }

    [Fact]
    public void Compute_Rfc2202Case1_Sha1()
    {
        var mac = HmacSignature.Compute(HmacAlgorithm.Sha1, Rfc4231Case1Key, Rfc4231Case1Data);

        Assert.Equal("b617318655057264e28bc0b6fb378c8ef146be00", Convert.ToHexStringLower(mac));
    }

    [Fact]
    public void Compute_Rfc4231Case2_Sha256()
    {
        var mac = HmacSignature.Compute(HmacAlgorithm.Sha256, JefeKey, WhatDoYaData);

        Assert.Equal("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", Convert.ToHexStringLower(mac));
    }

    [Fact]
    public void Compute_Rfc2202Case2_Sha1()
    {
        var mac = HmacSignature.Compute(HmacAlgorithm.Sha1, JefeKey, WhatDoYaData);

        Assert.Equal("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79", Convert.ToHexStringLower(mac));
    }

    [Fact]
    public void Compute_UnknownAlgorithm_Throws()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => HmacSignature.Compute((HmacAlgorithm)99, JefeKey, WhatDoYaData));
    }

    [Fact]
    public void MatchesAny_CandidateUnderSecondSecret_Matches()
    {
        var ring = WebhookSecretRing.FromUtf8("k1", "k2");
        var wrongLength = new byte[10];
        var underK2 = HmacSignature.Compute(HmacAlgorithm.Sha256, "k2"u8.ToArray(), WhatDoYaData);

        Assert.True(HmacSignature.MatchesAny(HmacAlgorithm.Sha256, ring, WhatDoYaData, [wrongLength, underK2]));
    }

    [Fact]
    public void MatchesAny_RightLengthButWrong_ReturnsFalse()
    {
        var ring = WebhookSecretRing.FromUtf8("k1", "k2");
        var wrong = new byte[32];

        Assert.False(HmacSignature.MatchesAny(HmacAlgorithm.Sha256, ring, WhatDoYaData, [wrong]));
    }

    [Fact]
    public void MatchesAny_EmptyCandidate_ReturnsFalseWithoutThrowing()
    {
        var ring = WebhookSecretRing.FromUtf8("k1", "k2");

        Assert.False(HmacSignature.MatchesAny(HmacAlgorithm.Sha256, ring, WhatDoYaData, [[]]));
    }

    [Fact]
    public void MatchesAny_CandidateLongerThanDigest_ReturnsFalseWithoutThrowing()
    {
        var ring = WebhookSecretRing.FromUtf8("k1", "k2");
        var tooLong = new byte[64];

        Assert.False(HmacSignature.MatchesAny(HmacAlgorithm.Sha256, ring, WhatDoYaData, [tooLong]));
    }

    [Fact]
    public void MatchesAny_Sha1LengthCandidateCheckedUnderSha256_ReturnsFalse()
    {
        var ring = WebhookSecretRing.FromUtf8("k1", "k2");
        var sha1Mac = HmacSignature.Compute(HmacAlgorithm.Sha1, "k1"u8.ToArray(), WhatDoYaData);

        Assert.False(HmacSignature.MatchesAny(HmacAlgorithm.Sha256, ring, WhatDoYaData, [sha1Mac]));
    }

    [Fact]
    public void MatchesAny_EmptyCandidateList_ReturnsFalse()
    {
        var ring = WebhookSecretRing.FromUtf8("k1", "k2");

        Assert.False(HmacSignature.MatchesAny(HmacAlgorithm.Sha256, ring, WhatDoYaData, []));
    }

    [Fact]
    public void GenericHmac_Sha1HexEncoding_Rfc2202Case2_Verifies()
    {
        var scheme = new GenericHmacScheme(new GenericHmacOptions
        {
            Name = "sha1-hex",
            Algorithm = HmacAlgorithm.Sha1,
            Encoding = SignatureEncoding.Hex,
        });
        var time = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(1_800_000_000));
        var request = new WebhookRequest(
            [new KeyValuePair<string, string>("X-Signature", "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79")],
            WhatDoYaData);

        var result = scheme.Verify(request, WebhookSecretRing.FromUtf8("Jefe"), time);

        Assert.True(result.IsValid);
    }
}
