using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

/// <summary>
/// Property-style sweep over seeded random deliveries: every single-character or single-bit change to signed material
/// must invalidate the signature with a documented failure reason, and no input may throw.
/// </summary>
public class MutationPropertyTests
{
    private const int Seed = 2024;
    private const int CaseCount = 50;
    private const int MaxBitFlipBytes = 8;
    private const int MaxTruncateOrAppend = 8;
    private const string Alnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    private const string HexDigits = "0123456789abcdef";
    private const string Base64Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
    private static readonly WebhookFailureReason[] AllowedFailures =
    [
        WebhookFailureReason.SignatureMismatch,
        WebhookFailureReason.MalformedHeader,
        WebhookFailureReason.TimestampOutOfTolerance,
    ];

    /// <summary>
    /// One delivery under test. <see cref="Mac"/> computes the HMAC over the material the scheme signs, and
    /// <see cref="Headers"/> places an already-encoded signature into the scheme's headers.
    /// </summary>
    private sealed record Delivery(string Secret, string Id, long Timestamp, byte[] Body);

    private sealed record Profile(
        string Name,
        IWebhookScheme Scheme,
        bool Base64,
        bool HasTimestamp,
        Func<Delivery, byte[]> Mac,
        Func<Delivery, string, (string Name, string Value)[]> Headers);

    private static readonly Profile[] Profiles =
    [
        new(
            "github",
            new GitHubScheme(),
            Base64: false,
            HasTimestamp: false,
            Mac: d => HMACSHA256.HashData(Key(d), d.Body),
            Headers: (d, enc) => [(GitHubScheme.SignatureHeader, "sha256=" + enc)]),
        new(
            "stripe",
            new StripeScheme(),
            Base64: false,
            HasTimestamp: true,
            Mac: d => HMACSHA256.HashData(Key(d), Join($"{d.Timestamp}.", d.Body)),
            Headers: (d, enc) => [(StripeScheme.SignatureHeader, $"t={d.Timestamp},v1={enc}")]),
        new(
            "slack",
            new SlackScheme(),
            Base64: false,
            HasTimestamp: true,
            Mac: d => HMACSHA256.HashData(Key(d), Join($"v0:{d.Timestamp}:", d.Body)),
            Headers: (d, enc) =>
            [
                (SlackScheme.SignatureHeader, "v0=" + enc),
                (SlackScheme.TimestampHeader, d.Timestamp.ToString(CultureInfo.InvariantCulture)),
            ]),
        new(
            "standard-webhooks",
            new StandardWebhooksScheme(),
            Base64: true,
            HasTimestamp: true,
            Mac: d => HMACSHA256.HashData(Key(d), Join($"{d.Id}.{d.Timestamp}.", d.Body)),
            Headers: (d, enc) =>
            [
                (StandardWebhooksScheme.IdHeader, d.Id),
                (StandardWebhooksScheme.TimestampHeader, d.Timestamp.ToString(CultureInfo.InvariantCulture)),
                (StandardWebhooksScheme.SignatureHeader, "v1," + enc),
            ]),
        new(
            "generic-hex",
            new GenericHmacScheme(new GenericHmacOptions
            {
                Name = "generic-hex",
                SignatureHeader = "X-Signature",
                SignaturePrefix = "sha256=",
                TimestampHeader = "X-Timestamp",
            }),
            Base64: false,
            HasTimestamp: true,
            Mac: d => HMACSHA256.HashData(Key(d), Join($"{d.Timestamp}.", d.Body)),
            Headers: (d, enc) =>
            [
                ("X-Signature", "sha256=" + enc),
                ("X-Timestamp", d.Timestamp.ToString(CultureInfo.InvariantCulture)),
            ]),
        new(
            "generic-base64",
            new GenericHmacScheme(new GenericHmacOptions
            {
                Name = "generic-base64",
                SignatureHeader = "X-Signature-B64",
                Encoding = SignatureEncoding.Base64,
                Algorithm = HmacAlgorithm.Sha512,
            }),
            Base64: true,
            HasTimestamp: false,
            Mac: d => HMACSHA512.HashData(Key(d), d.Body),
            Headers: (d, enc) => [("X-Signature-B64", enc)]),
    ];

    public static TheoryData<string> ProfileNames()
    {
        var data = new TheoryData<string>();
        foreach (var p in Profiles)
        {
            data.Add(p.Name);
        }

        return data;
    }

    public static TheoryData<string> TimestampProfileNames()
    {
        var data = new TheoryData<string>();
        foreach (var p in Profiles.Where(p => p.HasTimestamp))
        {
            data.Add(p.Name);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(ProfileNames))]
    public void Verify_RandomValidDeliveries_Succeed(string name)
    {
        var profile = Get(name);
        var rng = new Random(Seed);
        for (var i = 0; i < CaseCount; i++)
        {
            var delivery = RandomDelivery(rng);
            var result = Verify(profile, delivery, Encode(profile, delivery), delivery.Secret, Now);
            Assert.True(result.IsValid, $"{name} case {i}: rejected with {result.FailureReason}.");
        }
    }

    [Theory]
    [MemberData(nameof(ProfileNames))]
    public void Verify_SingleBitFlippedBody_Fails(string name)
    {
        var profile = Get(name);
        var rng = new Random(Seed);
        for (var i = 0; i < CaseCount; i++)
        {
            var delivery = RandomDelivery(rng);
            var encoded = Encode(profile, delivery);
            var positions = delivery.Body.Length < 40
                ? Enumerable.Range(0, delivery.Body.Length).ToArray()
                : SampleDistinct(rng, delivery.Body.Length, MaxBitFlipBytes);

            foreach (var position in positions)
            {
                for (var bit = 0; bit < 8; bit++)
                {
                    var body = (byte[])delivery.Body.Clone();
                    body[position] ^= (byte)(1 << bit);
                    AssertRejected(profile, delivery with { Body = body }, encoded, Now, $"case {i}, body byte {position} bit {bit}");
                }
            }
        }
    }

    [Theory]
    [MemberData(nameof(ProfileNames))]
    public void Verify_EverySignatureCharacterSubstituted_Fails(string name)
    {
        var profile = Get(name);
        var delivery = RandomDelivery(new Random(Seed));
        var encoded = Encode(profile, delivery);
        var alphabet = profile.Base64 ? Base64Chars : HexDigits;

        for (var position = 0; position < encoded.Length; position++)
        {
            foreach (var replacement in alphabet)
            {
                if (replacement == encoded[position])
                {
                    continue;
                }

                var mutated = encoded[..position] + replacement + encoded[(position + 1)..];
                AssertRejected(profile, delivery, mutated, Now, $"signature position {position} -> '{replacement}'");
            }
        }
    }

    [Theory]
    [MemberData(nameof(ProfileNames))]
    public void Verify_TruncatedOrExtendedSignature_Fails(string name)
    {
        var profile = Get(name);
        var rng = new Random(Seed);
        for (var i = 0; i < CaseCount; i++)
        {
            var delivery = RandomDelivery(rng);
            var encoded = Encode(profile, delivery);

            for (var k = 1; k <= MaxTruncateOrAppend; k++)
            {
                AssertRejected(profile, delivery, encoded[..^k], Now, $"case {i}, truncated by {k}");
                AssertRejected(profile, delivery, encoded + RandomHex(rng, k), Now, $"case {i}, extended by {k}");
            }
        }
    }

    [Theory]
    [MemberData(nameof(TimestampProfileNames))]
    public void Verify_TimestampShiftedByOneSecond_FailsWithExpectedReason(string name)
    {
        var profile = Get(name);
        var tolerance = ((ITimestampToleranceScheme)profile.Scheme).Tolerance;
        var rng = new Random(Seed);
        for (var i = 0; i < CaseCount; i++)
        {
            var delivery = RandomDelivery(rng);
            var encoded = Encode(profile, delivery);

            foreach (var shift in new long[] { -1, 1 })
            {
                var shifted = delivery with { Timestamp = delivery.Timestamp + shift };
                var signedAt = DateTimeOffset.FromUnixTimeSeconds(shifted.Timestamp);

                // At signing time the shifted timestamp is inside the window; at the window edge, shifting it back crosses the edge.
                foreach (var now in new[] { Now, Now + tolerance })
                {
                    var result = Verify(profile, shifted, encoded, delivery.Secret, now);
                    var expected = (now - signedAt).Duration() > tolerance
                        ? WebhookFailureReason.TimestampOutOfTolerance
                        : WebhookFailureReason.SignatureMismatch;
                    Assert.False(result.IsValid, $"{name} case {i}: shift {shift}s at {now:O} was accepted.");
                    Assert.True(result.FailureReason == expected, $"{name} case {i}: shift {shift}s at {now:O} gave {result.FailureReason}, expected {expected}.");
                }
            }
        }
    }

    [Fact]
    public void Verify_ChangedMessageId_Fails()
    {
        var profile = Get("standard-webhooks");
        var rng = new Random(Seed);
        for (var i = 0; i < CaseCount; i++)
        {
            var delivery = RandomDelivery(rng);
            var encoded = Encode(profile, delivery);

            for (var position = 0; position < delivery.Id.Length; position++)
            {
                var replacement = Alnum[(Alnum.IndexOf(delivery.Id[position], StringComparison.Ordinal) + 1) % Alnum.Length];
                var id = delivery.Id[..position] + replacement + delivery.Id[(position + 1)..];
                AssertRejected(profile, delivery with { Id = id }, encoded, Now, $"case {i}, id position {position}");
            }
        }
    }

    [Theory]
    [MemberData(nameof(ProfileNames))]
    public void Verify_SecretDifferingInLastCharacter_Fails(string name)
    {
        var profile = Get(name);
        var rng = new Random(Seed);
        for (var i = 0; i < CaseCount; i++)
        {
            var delivery = RandomDelivery(rng);
            var encoded = Encode(profile, delivery);
            var last = delivery.Secret[^1];
            var otherSecret = delivery.Secret[..^1] + (last == 'a' ? 'b' : 'a');

            var result = Verify(profile, delivery, encoded, otherSecret, Now);
            Assert.False(result.IsValid, $"{name} case {i}: accepted with a secret that differs in the last character.");
            Assert.True(AllowedFailures.Contains(result.FailureReason), $"{name} case {i}: unexpected reason {result.FailureReason}.");
        }
    }

    [Fact]
    public void Verify_ReorderedStripeElements_StillValid()
    {
        var profile = Get("stripe");
        var rng = new Random(Seed);
        for (var i = 0; i < CaseCount; i++)
        {
            var delivery = RandomDelivery(rng);
            var encoded = Encode(profile, delivery);
            var header = $"v1={encoded},t={delivery.Timestamp}";
            var request = new WebhookRequest([new KeyValuePair<string, string>(StripeScheme.SignatureHeader, header)], delivery.Body);

            var result = profile.Scheme.Verify(request, Ring(delivery.Secret), new FakeTimeProvider(Now));
            Assert.True(result.IsValid, $"case {i}: v1-first order rejected with {result.FailureReason}.");
        }
    }

    [Theory]
    [InlineData("github")]
    [InlineData("slack")]
    [InlineData("stripe")]
    public void Verify_UppercaseHexSignatures_StillValid(string name)
    {
        var profile = Get(name);
        var rng = new Random(Seed);
        for (var i = 0; i < CaseCount; i++)
        {
            var delivery = RandomDelivery(rng);
            var upper = Encode(profile, delivery).ToUpperInvariant();
            var result = Verify(profile, delivery, upper, delivery.Secret, Now);
            Assert.True(result.IsValid, $"{name} case {i}: uppercase hex rejected with {result.FailureReason}.");
        }
    }

    private static Profile Get(string name) => Profiles.Single(p => p.Name == name);

    private static byte[] Key(Delivery delivery) => Encoding.UTF8.GetBytes(delivery.Secret);

    private static byte[] Join(string prefix, byte[] body) => [.. Encoding.ASCII.GetBytes(prefix), .. body];

    // Secrets are used as raw UTF-8 key bytes for every scheme. The Standard Webhooks ring would base64-decode them,
    // which random printable text is not, so the scheme is exercised with the same key bytes its HMAC is keyed with.
    private static WebhookSecretRing Ring(string secret) => new([Encoding.UTF8.GetBytes(secret)]);

    private static Delivery RandomDelivery(Random rng)
    {
        var secret = RandomText(rng, rng.Next(8, 41), 33, 127);
        var id = RandomText(rng, rng.Next(8, 33), Alnum);
        var body = new byte[rng.Next(0, 301)];
        rng.NextBytes(body);
        return new Delivery(secret, id, Now.ToUnixTimeSeconds(), body);
    }

    private static string RandomText(Random rng, int length, int minInclusive, int maxExclusive)
    {
        var chars = new char[length];
        for (var i = 0; i < length; i++)
        {
            chars[i] = (char)rng.Next(minInclusive, maxExclusive);
        }

        return new string(chars);
    }

    private static string RandomText(Random rng, int length, string alphabet)
    {
        var chars = new char[length];
        for (var i = 0; i < length; i++)
        {
            chars[i] = alphabet[rng.Next(alphabet.Length)];
        }

        return new string(chars);
    }

    private static string RandomHex(Random rng, int length) => RandomText(rng, length, HexDigits);

    private static int[] SampleDistinct(Random rng, int count, int take)
    {
        var pool = Enumerable.Range(0, count).ToArray();
        for (var i = 0; i < take; i++)
        {
            var j = rng.Next(i, count);
            (pool[i], pool[j]) = (pool[j], pool[i]);
        }

        return pool[..take];
    }

    private static string Encode(Profile profile, Delivery delivery)
    {
        var mac = profile.Mac(delivery);
        return profile.Base64 ? Convert.ToBase64String(mac) : Convert.ToHexStringLower(mac);
    }

    private static WebhookRequest Build(Profile profile, Delivery delivery, string encoded)
    {
        var headers = profile.Headers(delivery, encoded).Select(h => new KeyValuePair<string, string>(h.Name, h.Value));
        return new WebhookRequest(headers, delivery.Body);
    }

    private static WebhookVerificationResult Verify(Profile profile, Delivery delivery, string encoded, string secret, DateTimeOffset now)
    {
        return profile.Scheme.Verify(Build(profile, delivery, encoded), Ring(secret), new FakeTimeProvider(now));
    }

    private static void AssertRejected(Profile profile, Delivery delivery, string encoded, DateTimeOffset now, string mutation)
    {
        var result = Verify(profile, delivery, encoded, delivery.Secret, now);
        Assert.False(result.IsValid, $"{profile.Name}: {mutation} was accepted.");
        Assert.True(AllowedFailures.Contains(result.FailureReason), $"{profile.Name}: {mutation} gave unexpected reason {result.FailureReason}.");
    }
}
