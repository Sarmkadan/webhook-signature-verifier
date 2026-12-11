using System.Net;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.AspNetCore;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public sealed record BindingPayload(int A);

public sealed class BindingOrderTests : IAsyncLifetime
{
    private const long Now = 1_700_000_000;
    private WebApplication _app = null!;
    private HttpClient _client = null!;

    public async Task InitializeAsync()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton<TimeProvider>(new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(Now)));
        builder.Services.AddWebhookVerification(o =>
        {
            o.AddGitHub("gh-secret");
            o.AddSlack("sl-secret");
        });
        _app = builder.Build();
        _app.MapWebhook("/hooks/github/json", "github", (BindingPayload p) => Results.Text(p.A.ToString(CultureInfo.InvariantCulture)));
        _app.MapWebhook("/hooks/slack", "slack", ([FromForm] string text) => Results.Text(text));
        _app.MapWebhook("/hooks/github/context", "github", (HttpContext ctx) =>
            Results.Text(ctx.GetWebhookResult()?.MessageId ?? string.Empty));
        await _app.StartAsync();
        _client = _app.GetTestClient();
    }

    public async Task DisposeAsync()
    {
        _client.Dispose();
        await _app.DisposeAsync();
    }

    private static HttpRequestMessage GitHub(string path, string body, string secret = "gh-secret", string delivery = "abc")
    {
        var msg = new HttpRequestMessage(HttpMethod.Post, path) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        msg.Headers.Add(GitHubScheme.SignatureHeader, "sha256=" + TestSigning.HexHmac(secret, body));
        msg.Headers.Add(GitHubScheme.DeliveryHeader, delivery);
        return msg;
    }

    private static HttpRequestMessage Slack(string body, string secret = "sl-secret")
    {
        var msg = new HttpRequestMessage(HttpMethod.Post, "/hooks/slack")
        {
            Content = new StringContent(body, Encoding.UTF8, "application/x-www-form-urlencoded"),
        };
        msg.Headers.Add(SlackScheme.TimestampHeader, Now.ToString(CultureInfo.InvariantCulture));
        msg.Headers.Add(SlackScheme.SignatureHeader, "v0=" + TestSigning.HexHmac(secret, $"v0:{Now}:{body}"));
        return msg;
    }

    [Fact]
    public async Task JsonRecordParameter_ValidSignature_Binds()
    {
        const string body = "{\"a\":7}";
        var response = await _client.SendAsync(GitHub("/hooks/github/json", body));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("7", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task JsonRecordParameter_BadSignature_401BeforeBinding()
    {
        var response = await _client.SendAsync(GitHub("/hooks/github/json", "not json", secret: "wrong"));
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal("SignatureMismatch", doc.RootElement.GetProperty("reason").GetString());
    }

    [Fact]
    public async Task FormParameter_SlackSlashCommand_Binds()
    {
        var response = await _client.SendAsync(Slack("text=hello&team_id=T1"));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("hello", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task HttpContextHandler_VerifiedOnce()
    {
        var first = await _client.SendAsync(GitHub("/hooks/github/context", "{}", delivery: "once"));
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal("once", await first.Content.ReadAsStringAsync());

        var second = await _client.SendAsync(GitHub("/hooks/github/context", "{}", delivery: "once"));
        Assert.Equal(HttpStatusCode.Unauthorized, second.StatusCode);
        using var doc = JsonDocument.Parse(await second.Content.ReadAsStringAsync());
        Assert.Equal("Replayed", doc.RootElement.GetProperty("reason").GetString());
    }
}
