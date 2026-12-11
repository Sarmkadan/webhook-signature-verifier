using System.Globalization;
using System.Security.Cryptography;

namespace WebhookSignatureVerifier;

/// <summary>HMAC algorithm used by a scheme.</summary>
public enum HmacAlgorithm
{
    Sha256,
    Sha512,
    Sha1,
}

internal static class HmacSignature
{
    private const int MaxBase64Length = 4096;

    /// <summary>
    /// Maximum signature candidates taken from one header. Each candidate costs one HMAC per ring secret, so this bounds
    /// the work per request; entries after the first 16 <c>v1</c> values are ignored.
    /// </summary>
    public const int MaxCandidates = 16;

    public static byte[] Compute(HmacAlgorithm algorithm, byte[] key, ReadOnlySpan<byte> data)
    {
        return algorithm switch
        {
            HmacAlgorithm.Sha256 => HMACSHA256.HashData(key, data),
            HmacAlgorithm.Sha512 => HMACSHA512.HashData(key, data),
#pragma warning disable CA5350 // Some legacy providers only offer HMAC-SHA1; it is still sound as a MAC.
            HmacAlgorithm.Sha1 => HMACSHA1.HashData(key, data),
#pragma warning restore CA5350
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
        };
    }

    /// <summary>True when any secret in the ring produces one of the candidate signatures. Always constant-time per comparison.</summary>
    public static bool MatchesAny(HmacAlgorithm algorithm, WebhookSecretRing ring, ReadOnlySpan<byte> signedPayload, IReadOnlyList<byte[]> candidates)
    {
        return FindMatch(algorithm, ring, signedPayload, candidates) is not null;
    }

    /// <summary>
    /// Returns the candidate that a ring secret produces, or null. When several candidates match, the one matching the
    /// earliest secret in ring order is returned, so the result does not depend on the order of <paramref name="candidates"/>.
    /// </summary>
    public static byte[]? FindMatch(HmacAlgorithm algorithm, WebhookSecretRing ring, ReadOnlySpan<byte> signedPayload, IReadOnlyList<byte[]> candidates)
    {
        byte[]? matched = null;
        foreach (var secret in ring.Secrets)
        {
            var expected = Compute(algorithm, secret, signedPayload);
            foreach (var candidate in candidates)
            {
                // Non-short-circuit comparison keeps the amount of work independent of which secret matched.
                if (CryptographicOperations.FixedTimeEquals(expected, candidate))
                {
                    matched ??= candidate;
                }
            }
        }

        return matched;
    }

    public static byte[]? TryDecodeHex(string value)
    {
        if (value.Length == 0 || value.Length % 2 != 0)
        {
            return null;
        }

        try
        {
            return Convert.FromHexString(value);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>
    /// Strictly decodes standard base64 (RFC 4648 section 4). Returns null unless <paramref name="value"/> is canonical:
    /// only <c>A-Za-z0-9+/=</c>, length a multiple of 4, no more than 4096 characters, and re-encoding the decoded bytes
    /// yields exactly the input. Whitespace, url-safe characters and non-zero trailing bits are rejected so that each
    /// accepted signature has exactly one textual form.
    /// </summary>
    public static byte[]? TryDecodeBase64(string value)
    {
        if (value.Length == 0 || value.Length > MaxBase64Length || value.Length % 4 != 0)
        {
            return null;
        }

        foreach (var c in value)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('+' or '/' or '='))
            {
                return null;
            }
        }

        var buffer = new byte[value.Length / 4 * 3];
        if (!Convert.TryFromBase64String(value, buffer, out var written) || written == 0)
        {
            return null;
        }

        var decoded = buffer[..written];
        return string.Equals(Convert.ToBase64String(decoded), value, StringComparison.Ordinal) ? decoded : null;
    }

    public static bool TryParseUnixSeconds(string? value, out DateTimeOffset timestamp)
    {
        timestamp = default;
        if (value is null || !long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds))
        {
            return false;
        }

        if (seconds > DateTimeOffset.MaxValue.ToUnixTimeSeconds())
        {
            return false;
        }

        timestamp = DateTimeOffset.FromUnixTimeSeconds(seconds);
        return true;
    }

    public static WebhookVerificationResult? CheckTolerance(DateTimeOffset timestamp, TimeProvider time, TimeSpan tolerance)
    {
        var skew = time.GetUtcNow() - timestamp;
        if (skew.Duration() > tolerance)
        {
            return WebhookVerificationResult.Failure(
                WebhookFailureReason.TimestampOutOfTolerance,
                $"Timestamp is {Math.Abs(skew.TotalSeconds):F0}s away from now; tolerance is {tolerance.TotalSeconds:F0}s.");
        }

        return null;
    }
}
