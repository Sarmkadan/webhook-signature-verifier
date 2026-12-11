using System.Globalization;
using Microsoft.Extensions.Time.Testing;

namespace WebhookSignatureVerifier.Tests.Helpers;

[Collection("culture")]
public class HmacSignatureHelperTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000);
    private static readonly TimeSpan Tolerance = TimeSpan.FromMinutes(5);

    public static TheoryData<string, long> AcceptedUnixSeconds => new()
    {
        { "0", 0 },
        { "1700000000", 1_700_000_000 },
        { "0001700000000", 1_700_000_000 },
        { "253402300799", 253_402_300_799 },
    };

    [Theory]
    [MemberData(nameof(AcceptedUnixSeconds))]
    public void ParseUnixSeconds_AcceptsDigitsInvariantly(string value, long seconds)
    {
        Assert.True(HmacSignature.TryParseUnixSeconds(value, out var timestamp));
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(seconds), timestamp);
    }

    [Fact]
    public void ParseUnixSeconds_Zero_IsUnixEpoch()
    {
        Assert.True(HmacSignature.TryParseUnixSeconds("0", out var timestamp));
        Assert.Equal(new DateTimeOffset(1970, 1, 1, 0, 0, 0, TimeSpan.Zero), timestamp);
    }

    [Theory]
    [InlineData("253402300800")]
    [InlineData("9223372036854775807")]
    [InlineData("99999999999999999999")]
    [InlineData("-1")]
    [InlineData("+1")]
    [InlineData(" 1")]
    [InlineData("1 ")]
    [InlineData("1.5")]
    [InlineData("1e3")]
    [InlineData("١٢")]
    [InlineData("１")]
    [InlineData("")]
    [InlineData(null)]
    public void ParseUnixSeconds_RejectsInvalidInput(string? value)
    {
        Assert.False(HmacSignature.TryParseUnixSeconds(value, out var timestamp));
        Assert.Equal(default, timestamp);
    }

    [Theory]
    [InlineData("ar-SA")]
    [InlineData("tr-TR")]
    public void ParseUnixSeconds_AcceptedValues_AreCultureInvariant(string cultureName)
    {
        WithCulture(cultureName, () =>
        {
            foreach (var row in AcceptedUnixSeconds)
            {
                var value = (string)row[0];
                var seconds = (long)row[1];
                Assert.True(HmacSignature.TryParseUnixSeconds(value, out var timestamp), $"'{value}' rejected under {cultureName}");
                Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(seconds), timestamp);
            }
        });
    }

    [Fact]
    public void CheckTolerance_SkewExactlyAtTolerance_Passes()
    {
        var time = new FakeTimeProvider(Now);

        Assert.Null(HmacSignature.CheckTolerance(Now - Tolerance, time, Tolerance));
    }

    [Fact]
    public void CheckTolerance_PastSkewOneMillisecondOverTolerance_Fails()
    {
        var time = new FakeTimeProvider(Now);

        var result = HmacSignature.CheckTolerance(Now - Tolerance - TimeSpan.FromMilliseconds(1), time, Tolerance);

        Assert.NotNull(result);
        Assert.Equal(WebhookFailureReason.TimestampOutOfTolerance, result.FailureReason);
        Assert.DoesNotContain("-", result.Detail);
        Assert.DoesNotContain("NaN", result.Detail);
    }

    [Fact]
    public void CheckTolerance_FutureSkewExactlyAtTolerance_Passes()
    {
        var time = new FakeTimeProvider(Now);

        Assert.Null(HmacSignature.CheckTolerance(Now + Tolerance, time, Tolerance));
    }

    [Fact]
    public void CheckTolerance_FutureSkewOneMillisecondOverTolerance_Fails()
    {
        var time = new FakeTimeProvider(Now);

        var result = HmacSignature.CheckTolerance(Now + Tolerance + TimeSpan.FromMilliseconds(1), time, Tolerance);

        Assert.NotNull(result);
        Assert.Equal(WebhookFailureReason.TimestampOutOfTolerance, result.FailureReason);
        Assert.DoesNotContain("-", result.Detail);
        Assert.DoesNotContain("NaN", result.Detail);
    }

    [Theory]
    [InlineData("")]
    [InlineData("abc")]
    [InlineData("zz")]
    public void TryDecodeHex_InvalidInput_ReturnsNull(string value)
    {
        Assert.Null(HmacSignature.TryDecodeHex(value));
    }

    [Fact]
    public void TryDecodeHex_UpperAndLowerCase_DecodeToSameBytes()
    {
        var upper = HmacSignature.TryDecodeHex("ABCDEF");
        var lower = HmacSignature.TryDecodeHex("abcdef");

        Assert.NotNull(upper);
        Assert.Equal(upper, lower);
    }

    [Fact]
    public void RandomInput_NeverThrowsFromDecodersOrParser()
    {
        const string alphabet = "0123456789abcdefABCDEFxyzXYZ+/=-_ \t\r\n\0\u0007\u007F ١٢１é€😀\uD800";
        var random = new Random(12345);

        for (var i = 0; i < 5000; i++)
        {
            var chars = new char[random.Next(0, 65)];
            for (var j = 0; j < chars.Length; j++)
            {
                chars[j] = alphabet[random.Next(alphabet.Length)];
            }

            var input = new string(chars);
            _ = HmacSignature.TryDecodeHex(input);
            _ = HmacSignature.TryDecodeBase64(input);
            _ = HmacSignature.TryParseUnixSeconds(input, out _);
        }
    }

    [Fact]
    public void TryDecodeHex_RandomBytes_RoundTrip()
    {
        var random = new Random(12345);

        for (var i = 0; i < 5000; i++)
        {
            // Zero-length input is excluded: TryDecodeHex returns null for empty strings by contract.
            var bytes = new byte[random.Next(1, 65)];
            random.NextBytes(bytes);

            Assert.Equal(bytes, HmacSignature.TryDecodeHex(Convert.ToHexString(bytes)));
        }
    }

    private static void WithCulture(string name, Action body)
    {
        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(name);
            body();
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }
}
