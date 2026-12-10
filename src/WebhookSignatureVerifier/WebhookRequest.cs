namespace WebhookSignatureVerifier;

/// <summary>
/// Transport-neutral view of an inbound webhook: header lookup plus the exact raw body bytes.
/// </summary>
public sealed class WebhookRequest
{
    private readonly Dictionary<string, string> _headers;

    public WebhookRequest(IEnumerable<KeyValuePair<string, string>> headers, ReadOnlyMemory<byte> body)
    {
        ArgumentNullException.ThrowIfNull(headers);
        _headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (name, value) in headers)
        {
            _headers[name] = value;
        }

        Body = body;
    }

    /// <summary>Gets the raw, unmodified request body.</summary>
    public ReadOnlyMemory<byte> Body { get; }

    /// <summary>Returns the header value (case-insensitive name), or <c>null</c> when absent or blank.</summary>
    public string? GetHeader(string name)
    {
        return _headers.TryGetValue(name, out var value) && !string.IsNullOrWhiteSpace(value) ? value.Trim() : null;
    }
}
