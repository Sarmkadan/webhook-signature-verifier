using System.Security.Cryptography;
using System.Text;
using WebhookSignatureVerifier;

namespace WebhookSignatureVerifier.Tests;

internal static class TestSigning
{
    public static string HexHmac(string secret, string payload)
    {
        return Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(payload)));
    }

    public static WebhookRequest Request(string body, params (string Name, string Value)[] headers)
    {
        return new WebhookRequest(headers.Select(h => new KeyValuePair<string, string>(h.Name, h.Value)), Encoding.UTF8.GetBytes(body));
    }
}
