using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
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
    private int _rawRuns;
    private readonly TaskCompletionSource _serverSawAbort = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public sealed record Ping(string Zen, int HookId);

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
        _app.Use(async (ctx, next) =>
        {
            try
            {
                await next(ctx);
            }
            catch (OperationCanceledException) when (ctx.RequestAborted.IsCancellationRequested)
            {
                _serverSawAbort.TrySetResult();
            }
        });
        _app.MapWebhook("/hooks/github", "github", async (HttpContext ctx) =>
        {
            using var reader = new StreamReader(ctx.Request.Body);
            var text = await reader.ReadToEndAsync();
            return Results.Text($"{text}|{ctx.GetWebhookBody().Length}|{ctx.GetWebhookResult()?.MessageId}");
        });
        // Returns the verified bytes base64-encoded so binary and compressed bodies survive the text transport.
        _app.MapWebhook("/hooks/raw", "github", (HttpContext ctx) =>
        {
            Interlocked.Increment(ref _rawRuns);
            return Results.Text(Convert.ToBase64String(ctx.GetWebhookBody().Span));
        });
        _app.MapWebhook("/hooks/json", "github", (Ping ping) => Results.Text($"{ping.Zen}|{ping.HookId}"));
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

    private static HttpRequestMessage SignedRaw(string path, byte[] body, string secret = "gh-secret", string delivery = "abc")
    {
        var msg = new HttpRequestMessage(HttpMethod.Post, path) { Content = new ByteArrayContent(body) };
        msg.Headers.Add(GitHubScheme.SignatureHeader, "sha256=" + Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), body)));
        msg.Headers.Add(GitHubScheme.DeliveryHeader, delivery);
        return msg;
    }

    private static byte[] Gzip(byte[] plain)
    {
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.SmallestSize, leaveOpen: true))
        {
            gz.Write(plain);
        }

        return ms.ToArray();
    }

    private static string Base64(byte[] bytes) => Convert.ToBase64String(bytes);

    [Fact]
    public async Task ChunkedBodyWithoutContentLength_OverLimit_Returns413WithoutBufferingAll()
    {
        // 4 MiB streamed without Content-Length against a 64-byte limit: the filter must stop reading early.
        var content = new ScriptedContent(chunks: 4096, chunkSize: 1024);
        var msg = new HttpRequestMessage(HttpMethod.Post, "/hooks/raw") { Content = content };
        msg.Headers.Add(GitHubScheme.SignatureHeader, "sha256=00");
        msg.Headers.Add(GitHubScheme.DeliveryHeader, "chunked");

        var response = await _client.SendAsync(msg).WaitAsync(TimeSpan.FromSeconds(20));

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.Equal(0, _rawRuns);
        Assert.True(content.BytesWritten < 1024 * 1024, $"Client wrote {content.BytesWritten} bytes; the server should stop reading near the 64-byte limit.");
    }

    [Fact]
    public async Task BodyExactlyAtMaxBodyBytes_IsAccepted()
    {
        var body = new string('x', 64);
        var response = await _client.SendAsync(SignedRaw("/hooks/raw", Encoding.UTF8.GetBytes(body)));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(Base64(Encoding.UTF8.GetBytes(body)), await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task EmptyBody_WithValidSignature_IsAccepted()
    {
        var response = await _client.SendAsync(SignedRaw("/hooks/raw", []));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(string.Empty, await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task NonUtf8BinaryBody_IsVerifiedAndHandedOverUnchanged()
    {
        byte[] body = [0xFF, 0xFE, 0x80, 0x00, 0xC3, 0x28, 0xED, 0xA0, 0x80];
        var response = await _client.SendAsync(SignedRaw("/hooks/raw", body));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(Base64(body), await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task GzipBody_SignatureCoversBytesAsSent_AndBodyIsNotDecoded()
    {
        var gzipped = Gzip(Encoding.UTF8.GetBytes("{\"a\":1}"));
        var msg = SignedRaw("/hooks/raw", gzipped);
        msg.Content!.Headers.ContentEncoding.Add("gzip");

        var response = await _client.SendAsync(msg);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(Base64(gzipped), await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task GzipBody_SignatureOverDecodedBytes_Returns401()
    {
        var plain = Encoding.UTF8.GetBytes("{\"a\":1}");
        var msg = SignedRaw("/hooks/raw", Gzip(plain));
        msg.Headers.Remove(GitHubScheme.SignatureHeader);
        msg.Headers.Add(GitHubScheme.SignatureHeader, "sha256=" + Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes("gh-secret"), plain)));
        msg.Content!.Headers.ContentEncoding.Add("gzip");

        var response = await _client.SendAsync(msg);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(0, _rawRuns);
    }

    [Fact]
    public async Task HandlerBindingJsonRecord_RunsOnlyAfterVerification()
    {
        var json = Encoding.UTF8.GetBytes("{\"zen\":\"ok\",\"hookId\":7}");
        var msg = SignedRaw("/hooks/json", json);
        msg.Content!.Headers.ContentType = new("application/json");

        var response = await _client.SendAsync(msg);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("ok|7", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task MalformedJson_WithBadSignature_Returns401NotBindingError()
    {
        // Binding would fail with 400 on this body; verification must reject first, so binding never runs.
        var msg = SignedRaw("/hooks/json", Encoding.UTF8.GetBytes("{not json"), secret: "wrong");
        msg.Content!.Headers.ContentType = new("application/json");

        var response = await _client.SendAsync(msg);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task DeclaredContentLengthZero_WithNonEmptyBody_IsRejectedAndHandlerDoesNotRun()
    {
        // Declared length 0 means the server reads an empty body. It is verified as empty, so the signature over the
        // real payload does not match and the handler never runs with bytes that were not verified.
        var body = Encoding.UTF8.GetBytes("{\"a\":1}");
        var msg = SignedRaw("/hooks/raw", body);
        msg.Content!.Headers.ContentLength = 0;

        var response = await _client.SendAsync(msg);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal("SignatureMismatch", doc.RootElement.GetProperty("reason").GetString());
        Assert.Equal(0, _rawRuns);
    }

    [Fact]
    public async Task DuplicateSignatureHeaders_AreCommaJoinedAndRejectedAs400()
    {
        // Repeated headers reach the scheme as one comma-joined value ("sha256=<hex>,sha256=<hex>"). That is not valid hex,
        // so the GitHub scheme reports MalformedHeader. Neither copy is picked, so a valid first copy does not rescue the request.
        var body = Encoding.UTF8.GetBytes("{}");
        var valid = "sha256=" + Convert.ToHexStringLower(HMACSHA256.HashData(Encoding.UTF8.GetBytes("gh-secret"), body));

        var identical = SignedRaw("/hooks/raw", body);
        identical.Headers.Add(GitHubScheme.SignatureHeader, valid);
        var identicalResponse = await _client.SendAsync(identical);

        var validThenJunk = SignedRaw("/hooks/raw", body, delivery: "dup2");
        validThenJunk.Headers.Add(GitHubScheme.SignatureHeader, "sha256=00");
        var junkResponse = await _client.SendAsync(validThenJunk);

        foreach (var response in new[] { identicalResponse, junkResponse })
        {
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            Assert.Equal("MalformedHeader", doc.RootElement.GetProperty("reason").GetString());
        }

        Assert.Equal(0, _rawRuns);
    }

    [Fact]
    public async Task ClientCancelsDuringBodyRead_HandlerIsNotRunAndServerObservesAbort()
    {
        var content = new ScriptedContent(chunks: 1, chunkSize: 10, stallAfterFirstChunk: true);
        var msg = new HttpRequestMessage(HttpMethod.Post, "/hooks/raw") { Content = content };
        msg.Headers.Add(GitHubScheme.SignatureHeader, "sha256=00");
        msg.Headers.Add(GitHubScheme.DeliveryHeader, "cancel");
        using var cts = new CancellationTokenSource();

        var send = _client.SendAsync(msg, cts.Token);
        await content.FirstChunkWritten.WaitAsync(TimeSpan.FromSeconds(10));
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => send).WaitAsync(TimeSpan.FromSeconds(10));
        await _serverSawAbort.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(0, _rawRuns);
    }

    /// <summary>Writes <c>chunks</c> blocks of <c>chunkSize</c> bytes with no Content-Length, optionally stalling after the first.</summary>
    private sealed class ScriptedContent(int chunks, int chunkSize, bool stallAfterFirstChunk = false) : HttpContent
    {
        private readonly TaskCompletionSource _firstChunkWritten = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public long BytesWritten { get; private set; }

        public Task FirstChunkWritten => _firstChunkWritten.Task;

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            SerializeToStreamAsync(stream, context, CancellationToken.None);

        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
        {
            var chunk = new byte[chunkSize];
            for (var i = 0; i < chunks; i++)
            {
                await stream.WriteAsync(chunk, cancellationToken);
                await stream.FlushAsync(cancellationToken);
                BytesWritten += chunkSize;
                _firstChunkWritten.TrySetResult();
                if (stallAfterFirstChunk && i == 0)
                {
                    await Task.Delay(Timeout.Infinite, cancellationToken);
                }
            }
        }

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }
}
