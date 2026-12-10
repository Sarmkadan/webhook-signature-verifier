using System.Text;

namespace WebhookSignatureVerifier;

internal static class SignedPayload
{
    /// <summary>Concatenates an ASCII prefix with the raw body without re-encoding the body.</summary>
    public static byte[] Build(string prefix, ReadOnlySpan<byte> body)
    {
        var prefixLength = Encoding.UTF8.GetByteCount(prefix);
        var buffer = new byte[prefixLength + body.Length];
        Encoding.UTF8.GetBytes(prefix, buffer);
        body.CopyTo(buffer.AsSpan(prefixLength));
        return buffer;
    }
}
