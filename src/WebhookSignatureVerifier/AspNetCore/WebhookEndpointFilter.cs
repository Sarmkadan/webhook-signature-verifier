using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace WebhookSignatureVerifier.AspNetCore;

/// <summary>
/// Buffers the raw request body (bounded by <see cref="WebhookVerificationOptions.MaxBodyBytes"/>), verifies it and
/// short-circuits with a ProblemDetails response on failure. The handler can re-read the body from the start.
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
        var verifier = http.RequestServices.GetRequiredService<WebhookVerifier>();
        var max = verifier.Options.MaxBodyBytes;

        var body = await ReadBodyAsync(http.Request, max, http.RequestAborted).ConfigureAwait(false);
        if (body is null)
        {
            return Reject(WebhookVerificationResult.Failure(WebhookFailureReason.BodyTooLarge, $"Body exceeds {max} bytes."));
        }

        var headers = http.Request.Headers.Select(h => new KeyValuePair<string, string>(h.Key, h.Value.ToString()));
        var result = await verifier.VerifyAsync(SchemeName, new WebhookRequest(headers, body), http.RequestAborted).ConfigureAwait(false);
        if (!result.IsValid)
        {
            return Reject(result);
        }

        http.Items[ResultItemKey] = result;
        http.Items[BodyItemKey] = body;
        http.Request.Body = new MemoryStream(body, writable: false);
        return await next(context).ConfigureAwait(false);
    }

    internal static int StatusFor(WebhookFailureReason reason) => reason switch
    {
        WebhookFailureReason.MissingHeader or WebhookFailureReason.MalformedHeader => StatusCodes.Status400BadRequest,
        WebhookFailureReason.BodyTooLarge => StatusCodes.Status413PayloadTooLarge,
        WebhookFailureReason.UnknownScheme => StatusCodes.Status500InternalServerError,
        _ => StatusCodes.Status401Unauthorized,
    };

    private static Microsoft.AspNetCore.Http.HttpResults.ProblemHttpResult Reject(WebhookVerificationResult result)
    {
        return TypedResults.Problem(
            title: "Webhook verification failed",
            detail: result.Detail,
            statusCode: StatusFor(result.FailureReason),
            extensions: new Dictionary<string, object?> { ["reason"] = result.FailureReason.ToString() });
    }

    private static async Task<byte[]?> ReadBodyAsync(HttpRequest request, long max, CancellationToken ct)
    {
        if (request.ContentLength is { } declared && declared > max)
        {
            return null;
        }

        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        int read;
        while ((read = await request.Body.ReadAsync(chunk, ct).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > max)
            {
                return null;
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }
}
