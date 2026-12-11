using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.Extensions.DependencyInjection;

namespace WebhookSignatureVerifier.AspNetCore;

/// <summary>Reads, verifies and stores one webhook delivery. Shared by the pre-binding wrapper and the endpoint filter.</summary>
internal static class WebhookRequestVerification
{
    /// <summary>
    /// Returns <c>null</c> when the delivery is accepted: the result and buffered body are stored in <see cref="HttpContext.Items"/>
    /// and <see cref="HttpRequest.Body"/> is replaced by a stream positioned at the start. Otherwise returns the rejection.
    /// </summary>
    internal static async ValueTask<IResult?> VerifyRequestAsync(HttpContext http, string schemeName)
    {
        var verifier = http.RequestServices.GetRequiredService<WebhookVerifier>();
        var max = verifier.Options.MaxBodyBytes;

        if (!verifier.HasScheme(schemeName))
        {
            return Reject(WebhookVerificationResult.Failure(WebhookFailureReason.UnknownScheme, $"No webhook scheme named '{schemeName}' is registered."));
        }

        var body = await ReadBodyAsync(http.Request, max, http.RequestAborted).ConfigureAwait(false);
        if (body is null)
        {
            return Reject(WebhookVerificationResult.Failure(WebhookFailureReason.BodyTooLarge, $"Body exceeds {max} bytes."));
        }

        var headers = http.Request.Headers.Select(h => new KeyValuePair<string, string>(h.Key, h.Value.ToString()));
        var result = await verifier.VerifyAsync(schemeName, new WebhookRequest(headers, body), http.RequestAborted).ConfigureAwait(false);
        if (!result.IsValid)
        {
            return Reject(result);
        }

        http.Items[WebhookEndpointFilter.ResultItemKey] = result;
        http.Items[WebhookEndpointFilter.BodyItemKey] = body;
        http.Request.Body = new MemoryStream(body, writable: false);
        return null;
    }

    internal static bool IsAlreadyVerified(HttpContext http) => http.Items.ContainsKey(WebhookEndpointFilter.ResultItemKey);

    internal static int StatusFor(WebhookFailureReason reason) => reason switch
    {
        WebhookFailureReason.MissingHeader or WebhookFailureReason.MalformedHeader => StatusCodes.Status400BadRequest,
        WebhookFailureReason.BodyTooLarge => StatusCodes.Status413PayloadTooLarge,
        WebhookFailureReason.UnknownScheme => StatusCodes.Status500InternalServerError,
        _ => StatusCodes.Status401Unauthorized,
    };

    private static ProblemHttpResult Reject(WebhookVerificationResult result)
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
