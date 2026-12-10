using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.AspNetCore;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public sealed class MapWebhookTests : IAsyncLifetime
{
    private WebApplication _app = null!;
    private HttpClient _client = null!;

    public async Task InitializeAsync()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton<TimeProvider>(new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(1_700_000_000)));
        builder.Services.AddWebhookVerification(o =>
        {
            o.MaxBodyBytes = 64;
            o.AddGitHub("gh-secret").AddStripe("st-secret");
        });
        _app = builder.Build();
        _app.MapWebhook("/hooks/github", "github", async (HttpContext ctx) =>
        {
            using var reader = new StreamReader(ctx.Request.Body);
            var text = await reader.ReadToEndAsync();
            return Results.Text($"{text}|{ctx.GetWebhookBody().Length}|{ctx.GetWebhookResult()?.MessageId}");
        });
        _app.MapWebhook("/hooks/stripe", "stripe", () => Results.Ok());
        _app.MapWebhook("/hooks/missing", "unregistered", () => Results.Ok());
        await _app.StartAsync();
        _client = _app.GetTestClient();
    }

    public async Task DisposeAsync()
    {
        _client.Dispose();
        await _app.DisposeAsync();
    }

    private static HttpRequestMessage GitHub(string body, string secret = "gh-secret", string delivery = "abc")
    {
        var msg = new HttpRequestMessage(HttpMethod.Post, "/hooks/github") { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        msg.Headers.Add(GitHubScheme.SignatureHeader, "sha256=" + TestSigning.HexHmac(secret, body));
        msg.Headers.Add(GitHubScheme.DeliveryHeader, delivery);
        return msg;
    }

    [Fact]
    public async Task ValidRequest_HandlerCanReadRawBody()
    {
        var response = await _client.SendAsync(GitHub("{\"a\":1}"));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("{\"a\":1}|7|abc", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task BadSignature_Returns401ProblemDetails()
    {
        var response = await _client.SendAsync(GitHub("{}", secret: "wrong"));
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal("SignatureMismatch", doc.RootElement.GetProperty("reason").GetString());
    }

    [Fact]
    public async Task Replay_Returns401()
    {
        Assert.Equal(HttpStatusCode.OK, (await _client.SendAsync(GitHub("{}", delivery: "r1"))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _client.SendAsync(GitHub("{}", delivery: "r1"))).StatusCode);
    }

    [Fact]
    public async Task MissingHeader_Returns400()
    {
        var response = await _client.PostAsync("/hooks/stripe", new StringContent("{}"));
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task OversizedBody_Returns413()
    {
        var response = await _client.SendAsync(GitHub(new string('x', 65)));
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
    }

    [Fact]
    public async Task UnregisteredScheme_Returns500()
    {
        var response = await _client.PostAsync("/hooks/missing", new StringContent("{}"));
        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
    }
}
