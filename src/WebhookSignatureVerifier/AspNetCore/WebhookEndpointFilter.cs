using Microsoft.AspNetCore.Http;

namespace WebhookSignatureVerifier.AspNetCore;

/// <summary>
/// Buffers the raw request body (bounded by <see cref="WebhookVerificationOptions.MaxBodyBytes"/>), verifies it and
/// short-circuits with a ProblemDetails response on failure. The handler can re-read the body from the start.
/// Skips verification when the request was already verified, e.g. by the pre-binding wrapper that
/// <see cref="WebhookEndpointRouteBuilderExtensions.RequireWebhookSignature"/> installs.
/// </summary>
public sealed class WebhookEndpointFilter : IEndpointFilter
{
    internal const string ResultItemKey = "WebhookSignatureVerifier.Result";
    internal const string BodyItemKey = "WebhookSignatureVerifier.Body";

    public WebhookEndpointFilter(string schemeName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(schemeName);
        SchemeName = schemeName;
    }

    public string SchemeName { get; }

    public async ValueTask<object?> InvokeAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(next);
        var http = context.HttpContext;
        if (!WebhookRequestVerification.IsAlreadyVerified(http))
        {
            var rejection = await WebhookRequestVerification.VerifyRequestAsync(http, SchemeName).ConfigureAwait(false);
            if (rejection is not null)
            {
                return rejection;
            }
        }

        return await next(context).ConfigureAwait(false);
    }
}
