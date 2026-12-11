namespace WebhookSignatureVerifier.Schemes;

/// <summary>Encoding of the signature value in the header.</summary>
public enum SignatureEncoding
{
    Hex,
    Base64,
}

/// <summary>Configuration for <see cref="GenericHmacScheme"/>.</summary>
public sealed class GenericHmacOptions
{
    /// <summary>Gets or sets the registry name of the scheme.</summary>
    public string Name { get; set; } = "hmac";

    public string SignatureHeader { get; set; } = "X-Signature";

    /// <summary>Gets or sets an optional literal prefix in front of the signature, for example <c>sha256=</c>.</summary>
    public string SignaturePrefix { get; set; } = string.Empty;

    public SignatureEncoding Encoding { get; set; } = SignatureEncoding.Hex;

    public HmacAlgorithm Algorithm { get; set; } = HmacAlgorithm.Sha256;

    /// <summary>
    /// Gets or sets an optional header with a unix-seconds timestamp. When set, the signed payload is
    /// <c>{timestamp}{TimestampSeparator}{body}</c> and the timestamp is checked against <see cref="Tolerance"/>.
    /// </summary>
    public string? TimestampHeader { get; set; }

    public string TimestampSeparator { get; set; } = ".";

    public TimeSpan Tolerance { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Gets or sets an optional header carrying a unique delivery id, used for replay detection.</summary>
    public string? IdHeader { get; set; }
}

/// <summary>Configurable HMAC verification for providers without a dedicated scheme.</summary>
public sealed class GenericHmacScheme : IWebhookScheme, ITimestampToleranceScheme
{
    private readonly GenericHmacOptions _options;

    public GenericHmacScheme(GenericHmacOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.Name);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.SignatureHeader);
        _options = options;
    }

    public string Name => _options.Name;

    public TimeSpan Tolerance => _options.TimestampHeader is null ? TimeSpan.Zero : _options.Tolerance;

    public WebhookVerificationResult Verify(WebhookRequest request, WebhookSecretRing secrets, TimeProvider timeProvider)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(timeProvider);

        var header = request.GetHeader(_options.SignatureHeader);
        if (header is null)
        {
            return WebhookVerificationResult.Failure(WebhookFailureReason.MissingHeader, $"{_options.SignatureHeader} is required.");
        }

        if (!header.StartsWith(_options.SignaturePrefix, StringComparison.Ordinal))
        {
            return WebhookVerificationResult.Failure(WebhookFailureReason.MalformedHeader, $"{_options.SignatureHeader} has an unexpected prefix.");
        }

        var encoded = header[_options.SignaturePrefix.Length..];
        var candidate = _options.Encoding == SignatureEncoding.Hex ? HmacSignature.TryDecodeHex(encoded) : HmacSignature.TryDecodeBase64(encoded);
        if (candidate is null)
        {
            return WebhookVerificationResult.Failure(WebhookFailureReason.MalformedHeader, $"{_options.SignatureHeader} is not valid {_options.Encoding}.");
        }

        DateTimeOffset? timestamp = null;
        byte[] payload;
        if (_options.TimestampHeader is { } tsHeader)
        {
            var ts = request.GetHeader(tsHeader);
            if (ts is null)
            {
                return WebhookVerificationResult.Failure(WebhookFailureReason.MissingHeader, $"{tsHeader} is required.");
            }

            if (!HmacSignature.TryParseUnixSeconds(ts, out var parsed))
            {
                return WebhookVerificationResult.Failure(WebhookFailureReason.MalformedHeader, $"{tsHeader} is not a unix timestamp.");
            }

            if (HmacSignature.CheckTolerance(parsed, timeProvider, _options.Tolerance) is { } late)
            {
                return late;
            }

            timestamp = parsed;
            payload = SignedPayload.Build(ts + _options.TimestampSeparator, request.Body.Span);
        }
        else
        {
            payload = request.Body.ToArray();
        }

        var id = _options.IdHeader is null ? null : request.GetHeader(_options.IdHeader);
        return HmacSignature.MatchesAny(_options.Algorithm, secrets, payload, [candidate])
            ? WebhookVerificationResult.Success(id, timestamp)
            : WebhookVerificationResult.Failure(WebhookFailureReason.SignatureMismatch, "Signature did not match an active secret.");
    }
}
