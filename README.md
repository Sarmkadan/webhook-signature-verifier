# webhook-signature-verifier

One verification layer for inbound webhooks in .NET 10: Standard Webhooks, GitHub, Stripe-format, Slack and configurable generic HMAC, with timing-safe comparison, clock-skew tolerance, key rotation and replay protection.

## Why

Every provider signs webhooks slightly differently, and every hand-written check tends to get one of these wrong:

- comparing signatures with `==` instead of a constant-time comparison;
- verifying a re-serialized body instead of the exact raw bytes;
- no timestamp tolerance, or no replay protection at all;
- no way to accept two secrets while rotating keys.

This library does those parts once. All comparisons use `CryptographicOperations.FixedTimeEquals`, time comes from `TimeProvider` (so it is testable), and there are no vendor SDK dependencies.

## Install

```bash
dotnet add package WebhookSignatureVerifier
```

Until the package is published, reference `src/WebhookSignatureVerifier/WebhookSignatureVerifier.csproj` directly.

## Quick start (ASP.NET Core minimal APIs)

```csharp
using WebhookSignatureVerifier.AspNetCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddWebhookVerification(o =>
{
    o.AddGitHub(builder.Configuration["GitHub:WebhookSecret"]!);
    // Two active secrets while rotating:
    o.AddStripe(builder.Configuration["Stripe:NewSecret"]!, builder.Configuration["Stripe:OldSecret"]!);
    o.AddSlack(builder.Configuration["Slack:SigningSecret"]!);
    o.AddStandardWebhooks(builder.Configuration["Webhooks:Secret"]!);
});

// Optional: persist replay ids across restarts.
builder.Services.AddSqliteReplayCache("Data Source=webhooks.db");

var app = builder.Build();

app.MapWebhook("/hooks/github", scheme: "github", async (HttpContext ctx) =>
{
    var raw = ctx.GetWebhookBody();          // exact verified bytes
    var delivery = ctx.GetWebhookResult()!.MessageId;
    return Results.Ok();
});

app.Run();
```

The endpoint filter buffers the body (bounded by `MaxBodyBytes`, 1 to 2,147,483,647 bytes, default 1 MiB), verifies it, and rejects bad requests with `application/problem+json`:

| Failure | Status |
|---|---|
| Missing / malformed header | 400 |
| Signature mismatch, timestamp out of tolerance, replay | 401 |
| Body too large | 413 |
| Scheme not registered (configuration bug) | 500 |

Verification runs before parameter binding, so a body is not deserialized or bound (`(PushEvent e) => ...`, `[FromForm] string text`) until its signature has been checked; a bad signature gets 401 even when the JSON is malformed. The handler can also read `HttpContext.Request.Body` from the start.

## Without ASP.NET Core

```csharp
var options = new WebhookVerificationOptions().AddGitHub("secret");
var verifier = new WebhookVerifier(options, new InMemoryReplayCache(), TimeProvider.System);

var result = await verifier.VerifyAsync("github", new WebhookRequest(headers, rawBody));
if (!result.IsValid) { /* result.FailureReason, result.Detail */ }
```

`VerifyAsync` rejects any body longer than `MaxBodyBytes` (default 1 MiB) with `WebhookFailureReason.BodyTooLarge` before computing any HMAC, so the limit applies to every host, not only ASP.NET Core.

## Built-in schemes

| Name | Headers | Signed payload |
|---|---|---|
| `standard-webhooks` | `webhook-id`, `webhook-timestamp`, `webhook-signature` (`v1,<base64>`) | `{id}.{timestamp}.{body}` |
| `github` | `X-Hub-Signature-256` (`sha256=<hex>`), `X-GitHub-Delivery` | `{body}` |
| `stripe` | `Stripe-Signature` (`t=...,v1=...`) | `{t}.{body}` |
| `slack` | `X-Slack-Signature` (`v0=<hex>`), `X-Slack-Request-Timestamp` | `v0:{ts}:{body}` |
| generic | configurable via `GenericHmacOptions` (header, prefix, hex/base64, SHA-256/512/1, optional timestamp and id headers) | `{body}` or `{ts}{sep}{body}` |

Custom formats implement `IWebhookScheme` and are registered with `options.AddScheme(scheme, ring)`.

## Replay protection

Schemes that expose a delivery id (Standard Webhooks `webhook-id`, GitHub, Stripe and Slack timestamp+signature, generic `IdHeader`) are recorded in an `IReplayCache`. For schemes with a signed timestamp (Standard Webhooks, Stripe, Slack, generic with `TimestampHeader`) an id is kept at least until its timestamp leaves the tolerance window, and never less than `ReplayWindow` (default 15 minutes). Schemes without a signed timestamp (GitHub, generic without `TimestampHeader`) are only protected for `ReplayWindow`. A failed signature never consumes an id. `InMemoryReplayCache` suits single instances; `SqliteReplayCache` survives restarts.

GitHub's `X-GitHub-Delivery` header is not covered by the signature, so by default (`GitHubReplayKey.DeliveryId`) the replay cache only de-duplicates honest redeliveries: a replayer can resend a captured body and signature with a new delivery id, or with the header removed. For replay protection that holds against that, use `GitHubReplayKey.Signature`, which keys the cache on the signature bound to the body. The trade-off is that a byte-identical body is rejected while it is within `ReplayWindow`, including a legitimate redelivery of the same event.

```csharp
o.AddGitHub(GitHubReplayKey.Signature, secret);
```

## Build and test

```bash
dotnet build
dotnet test
```

Tests are offline and use published vendor test vectors where they exist plus `FakeTimeProvider`.

## Roadmap

- v0.2: asymmetric Standard Webhooks (`v1a`, ed25519) signatures
- Distributed replay cache (Redis) and `IDistributedCache` adapter
- Additional presets (Shopify, Twilio, Svix-compatible aliases, Paddle)
- Options binding from `IConfiguration`, secrets resolved per request for multi-tenant setups
- Metrics and structured logging of rejections

## License

MIT, see [LICENSE](LICENSE).
