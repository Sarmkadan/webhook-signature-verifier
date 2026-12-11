using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace WebhookSignatureVerifier.AspNetCore;

public static class WebhookEndpointRouteBuilderExtensions
{
    /// <summary>Maps a POST endpoint whose handler runs only for verified, non-replayed deliveries.</summary>
    public static RouteHandlerBuilder MapWebhook(this IEndpointRouteBuilder endpoints, string pattern, string scheme, Delegate handler)
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentNullException.ThrowIfNull(handler);
        return endpoints.MapPost(pattern, handler).RequireWebhookSignature(scheme);
    }

    /// <summary>
    /// Adds webhook verification to any route handler. Verification runs before parameter binding, so a body is never
    /// deserialized or bound before its signature is checked; the endpoint filter remains as a fallback.
    /// </summary>
    public static RouteHandlerBuilder RequireWebhookSignature(this RouteHandlerBuilder builder, string scheme)
    {
        ArgumentNullException.ThrowIfNull(builder);
        var filter = new WebhookEndpointFilter(scheme);
        builder.AddEndpointFilter(filter).DisableAntiforgery();
        builder.Add(endpoint =>
        {
            endpoint.Metadata.Add(new WebhookSchemeMetadata(filter.SchemeName));
            var next = endpoint.RequestDelegate!;
            endpoint.RequestDelegate = async http =>
            {
                if (!WebhookRequestVerification.IsAlreadyVerified(http))
                {
                    var rejection = await WebhookRequestVerification.VerifyRequestAsync(http, filter.SchemeName).ConfigureAwait(false);
                    if (rejection is not null)
                    {
                        await rejection.ExecuteAsync(http).ConfigureAwait(false);
                        return;
                    }
                }

                await next(http).ConfigureAwait(false);
            };
        });
        return builder;
    }

    /// <summary>Gets the verified raw body bytes, or empty when the request was not verified.</summary>
    public static ReadOnlyMemory<byte> GetWebhookBody(this HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.Items.TryGetValue(WebhookEndpointFilter.BodyItemKey, out var body) && body is byte[] bytes ? bytes : ReadOnlyMemory<byte>.Empty;
    }

    /// <summary>Gets the verification result for the current request, or <c>null</c> if not verified.</summary>
    public static WebhookVerificationResult? GetWebhookResult(this HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.Items.TryGetValue(WebhookEndpointFilter.ResultItemKey, out var r) ? r as WebhookVerificationResult : null;
    }
}

/// <summary>Endpoint metadata recording the webhook scheme that <see cref="WebhookEndpointRouteBuilderExtensions.RequireWebhookSignature"/> verifies against.</summary>
public sealed record WebhookSchemeMetadata(string Scheme);
