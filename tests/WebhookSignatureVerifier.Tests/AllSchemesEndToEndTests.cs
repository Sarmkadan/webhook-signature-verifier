using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.AspNetCore;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public sealed class AllSchemesEndToEndTests : IAsyncLifetime
{
    private const long Now = 1_700_000_000;
    private const string GitHubSecret = "gh-secret";
    private const string StripeSecret = "st-secret";
    private const string SlackSecret = "sl-secret";
    private const string AcmeSecret = "acme-secret";
    private const string AcmeSignatureHeader = "X-Acme-Sig";
    private const string AcmeTimestampHeader = "X-Acme-Ts";
    private const string AcmeIdHeader = "X-Acme-Id";
    private const string GitHubDelivery = "gh-delivery-1";
    private const string StandardWebhooksId = "msg_2KWPBgLlAfxdpx2AI54pPJ85f4W";
    private const string AcmeId = "acme-evt-1";

    private static readonly byte[] StandardWebhooksKey = Encoding.UTF8.GetBytes("sw-secret-0123456789abcdef");
    private static readonly string StandardWebhooksSecret = "whsec_" + Convert.ToBase64String(StandardWebhooksKey);
    private static readonly byte[] WrongKey = Encoding.UTF8.GetBytes("not-the-secret");
    private static readonly byte[] Body = Encoding.UTF8.GetBytes("{\"id\":\"evt_1\"}");

    private WebApplication _app = null!;
    private HttpClient _client = null!;

    public sealed record Payload(string Id);

    public static TheoryData<string> AllSchemes => new("github", "stripe", "slack", "standard-webhooks", "acme");

    public static TheoryData<string> TimedSchemes => new("stripe", "slack", "standard-webhooks", "acme");

    public async Task InitializeAsync()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton<TimeProvider>(new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(Now)));
        builder.Services.AddWebhookVerification(o =>
        {
            o.MaxBodyBytes = 1024 * 1024;
            o.AddGitHub(GitHubSecret)
                .AddStripe(StripeSecret)
                .AddSlack(SlackSecret)
                .AddStandardWebhooks(StandardWebhooksSecret)
                .AddGenericHmac(new GenericHmacOptions
                {
                    Name = "acme",
                    SignatureHeader = AcmeSignatureHeader,
                    SignaturePrefix = "sha256=",
                    Encoding = SignatureEncoding.Base64,
                    TimestampHeader = AcmeTimestampHeader,
                    IdHeader = AcmeIdHeader,
                }, AcmeSecret);
        });
        _app = builder.Build();
        foreach (var scheme in new[] { "github", "stripe", "slack", "standard-webhooks", "acme" })
        {
            _app.MapWebhook("/hooks/" + scheme, scheme, (HttpContext ctx) => Results.Text(ctx.GetWebhookResult()!.MessageId ?? ""));
        }

        _app.MapWebhook("/hooks/github-json", "github", (Payload p) => Results.Text(p.Id));
        await _app.StartAsync();
        _client = _app.GetTestClient();
    }

    public async Task DisposeAsync()
    {
        _client.Dispose();
        await _app.DisposeAsync();
    }

    private static byte[] KeyFor(string scheme) => scheme switch
    {
        "github" => Encoding.UTF8.GetBytes(GitHubSecret),
        "stripe" => Encoding.UTF8.GetBytes(StripeSecret),
        "slack" => Encoding.UTF8.GetBytes(SlackSecret),
        "standard-webhooks" => StandardWebhooksKey,
        "acme" => Encoding.UTF8.GetBytes(AcmeSecret),
        _ => throw new ArgumentOutOfRangeException(nameof(scheme), scheme, "Unknown test scheme."),
    };

    private static string IdFor(string scheme) => scheme switch
    {
        "github" => GitHubDelivery,
        "standard-webhooks" => StandardWebhooksId,
        "acme" => AcmeId,
        _ => string.Empty, // Stripe and Slack carry no separate id header; their message id is derived from the signature.
    };

    private static string SignatureHeaderName(string scheme) => scheme switch
    {
        "github" => GitHubScheme.SignatureHeader,
        "stripe" => StripeScheme.SignatureHeader,
        "slack" => SlackScheme.SignatureHeader,
        "standard-webhooks" => StandardWebhooksScheme.SignatureHeader,
        "acme" => AcmeSignatureHeader,
        _ => throw new ArgumentOutOfRangeException(nameof(scheme), scheme, "Unknown test scheme."),
    };

    // Independent of the library: HMAC-SHA256 over prefix || body, computed directly with System.Security.Cryptography.
    private static byte[] Hmac(byte[] key, string prefix, byte[] body) =>
        HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(prefix).Concat(body).ToArray());

    private static string ExpectedMessageId(string scheme) => scheme switch
    {
        "stripe" => $"{Now}:{Convert.ToHexStringLower(Hmac(KeyFor("stripe"), $"{Now}.", Body))}",
        "slack" => $"{Now}:{Convert.ToHexStringLower(Hmac(KeyFor("slack"), $"v0:{Now}:", Body))}",
        _ => IdFor(scheme),
    };

    private static (string Name, string Value)[] SignatureHeaders(string scheme, byte[] key, byte[] body, long ts, string id) => scheme switch
    {
        "github" =>
        [
            (GitHubScheme.SignatureHeader, "sha256=" + Convert.ToHexStringLower(Hmac(key, string.Empty, body))),
            (GitHubScheme.DeliveryHeader, id),
        ],
        "stripe" =>
        [
            (StripeScheme.SignatureHeader, $"t={ts},v1={Convert.ToHexStringLower(Hmac(key, $"{ts}.", body))}"),
        ],
        "slack" =>
        [
            (SlackScheme.SignatureHeader, "v0=" + Convert.ToHexStringLower(Hmac(key, $"v0:{ts}:", body))),
            (SlackScheme.TimestampHeader, $"{ts}"),
        ],
        "standard-webhooks" =>
        [
            (StandardWebhooksScheme.IdHeader, id),
            (StandardWebhooksScheme.TimestampHeader, $"{ts}"),
            (StandardWebhooksScheme.SignatureHeader, "v1," + Convert.ToBase64String(Hmac(key, $"{id}.{ts}.", body))),
        ],
        "acme" =>
        [
            (AcmeSignatureHeader, "sha256=" + Convert.ToBase64String(Hmac(key, $"{ts}.", body))),
            (AcmeTimestampHeader, $"{ts}"),
            (AcmeIdHeader, id),
        ],
        _ => throw new ArgumentOutOfRangeException(nameof(scheme), scheme, "Unknown test scheme."),
    };

    private static HttpRequestMessage Signed(string scheme, byte[] body, long ts = Now, byte[]? key = null, string? path = null)
    {
        var msg = new HttpRequestMessage(HttpMethod.Post, path ?? "/hooks/" + scheme) { Content = new ByteArrayContent(body) };
        msg.Content.Headers.ContentType = new("application/json");
        foreach (var (name, value) in SignatureHeaders(scheme, key ?? KeyFor(scheme), body, ts, IdFor(scheme)))
        {
            msg.Headers.Add(name, value);
        }

        return msg;
    }

    private static async Task AssertRejected(HttpResponseMessage response, HttpStatusCode status, string reason)
    {
        Assert.Equal(status, response.StatusCode);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal(reason, doc.RootElement.GetProperty("reason").GetString());
    }

    [Theory]
    [MemberData(nameof(AllSchemes))]
    public async Task ValidSignature_Returns200WithSchemeMessageId(string scheme)
    {
        var response = await _client.SendAsync(Signed(scheme, Body));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(ExpectedMessageId(scheme), await response.Content.ReadAsStringAsync());
    }

    [Theory]
    [MemberData(nameof(AllSchemes))]
    public async Task ReplayedDelivery_Returns401Replayed(string scheme)
    {
        Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(Signed(scheme, Body))).StatusCode);

        await AssertRejected(await _client.SendAsync(Signed(scheme, Body)), HttpStatusCode.Unauthorized, "Replayed");
    }

    [Theory]
    [MemberData(nameof(AllSchemes))]
    public async Task WrongSecret_Returns401SignatureMismatch(string scheme)
    {
        var response = await _client.SendAsync(Signed(scheme, Body, key: WrongKey));

        await AssertRejected(response, HttpStatusCode.Unauthorized, "SignatureMismatch");
    }

    [Theory]
    [MemberData(nameof(TimedSchemes))]
    public async Task TimestampTenMinutesOld_Returns401TimestampOutOfTolerance(string scheme)
    {
        // The signature is valid for the old timestamp, so only the tolerance check can reject it.
        var response = await _client.SendAsync(Signed(scheme, Body, ts: Now - 600));

        await AssertRejected(response, HttpStatusCode.Unauthorized, "TimestampOutOfTolerance");
    }

    [Theory]
    [MemberData(nameof(AllSchemes))]
    public async Task MissingSignatureHeader_Returns400MissingHeader(string scheme)
    {
        var msg = Signed(scheme, Body);
        msg.Headers.Remove(SignatureHeaderName(scheme));

        await AssertRejected(await _client.SendAsync(msg), HttpStatusCode.BadRequest, "MissingHeader");
    }

    [Fact]
    public async Task StandardWebhooks_OneBadAndOneGoodV1Signature_Returns200()
    {
        var good = Convert.ToBase64String(Hmac(StandardWebhooksKey, $"{StandardWebhooksId}.{Now}.", Body));
        var bad = Convert.ToBase64String(new byte[32]);
        var msg = Signed("standard-webhooks", Body);
        msg.Headers.Remove(StandardWebhooksScheme.SignatureHeader);
        msg.Headers.Add(StandardWebhooksScheme.SignatureHeader, $"v1,{bad} v1,{good}");

        var response = await _client.SendAsync(msg);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(StandardWebhooksId, await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task GitHub_HeaderNamesInOddCasing_Returns200()
    {
        var msg = new HttpRequestMessage(HttpMethod.Post, "/hooks/github") { Content = new ByteArrayContent(Body) };
        msg.Headers.TryAddWithoutValidation("x-hub-signature-256", "sha256=" + Convert.ToHexStringLower(Hmac(KeyFor("github"), string.Empty, Body)));
        msg.Headers.TryAddWithoutValidation("X-GITHUB-delivery", GitHubDelivery);

        var response = await _client.SendAsync(msg);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(GitHubDelivery, await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Handler_CanBindJsonBody_AfterVerification()
    {
        var response = await _client.SendAsync(Signed("github", Body, path: "/hooks/github-json"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("evt_1", await response.Content.ReadAsStringAsync());
    }
}
