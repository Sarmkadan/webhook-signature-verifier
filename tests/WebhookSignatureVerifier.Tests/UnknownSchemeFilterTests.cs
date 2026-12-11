using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.AspNetCore;

namespace WebhookSignatureVerifier.Tests;

public sealed class UnknownSchemeFilterTests : IAsyncLifetime
{
    private WebApplication _app = null!;
    private HttpClient _client = null!;
    private bool _bodyRead;

    public async Task InitializeAsync()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton<TimeProvider>(new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(1_700_000_000)));
        builder.Services.AddWebhookVerification(o =>
        {
            o.AddGitHub("gh-secret");
        });
        _app = builder.Build();
        _app.Use(async (ctx, next) =>
        {
            ctx.Request.Body = new CountingStream(ctx.Request.Body, () => _bodyRead = true);
            await next(ctx);
        });
        _app.MapWebhook("/hooks/nope", "nope", () => Results.Ok());
        await _app.StartAsync();
        _client = _app.GetTestClient();
    }

    public async Task DisposeAsync()
    {
        _client.Dispose();
        await _app.DisposeAsync();
    }

    [Fact]
    public async Task UnknownScheme_Returns500WithoutReadingBody()
    {
        var response = await _client.PostAsync("/hooks/nope", new StringContent("{\"a\":1}"));

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal("UnknownScheme", doc.RootElement.GetProperty("reason").GetString());
        Assert.False(_bodyRead);
    }

    [Fact]
    public async Task UnknownScheme_ResponseMatchesPreviousShape()
    {
        var response = await _client.PostAsync("/hooks/nope", new StringContent("{}"));

        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        using var doc = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal("Webhook verification failed", doc.RootElement.GetProperty("title").GetString());
        Assert.Equal("No webhook scheme named 'nope' is registered.", doc.RootElement.GetProperty("detail").GetString());
    }

    private sealed class CountingStream : Stream
    {
        private readonly Stream _inner;
        private readonly Action _onRead;

        public CountingStream(Stream inner, Action onRead)
        {
            _inner = inner;
            _onRead = onRead;
        }

        public override bool CanRead => _inner.CanRead;
        public override bool CanSeek => _inner.CanSeek;
        public override bool CanWrite => _inner.CanWrite;
        public override long Length => _inner.Length;
        public override long Position { get => _inner.Position; set => _inner.Position = value; }

        public override void Flush() => _inner.Flush();
        public override int Read(byte[] buffer, int offset, int count)
        {
            _onRead();
            return _inner.Read(buffer, offset, count);
        }

        public override int Read(Span<byte> buffer)
        {
            _onRead();
            return _inner.Read(buffer);
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            _onRead();
            return _inner.ReadAsync(buffer, cancellationToken);
        }

        public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);
        public override void SetLength(long value) => _inner.SetLength(value);
        public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);
    }
}
