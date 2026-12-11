using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Caching;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

/// <summary>Pins the key, expiry, token and failure contract that custom <see cref="IReplayCache"/> implementations rely on.</summary>
public class VerifierReplayContractTests
{
    private const string Secret = "s";
    private const string Body = "{}";

    private readonly FakeTimeProvider _time = new(DateTimeOffset.FromUnixTimeSeconds(1_700_000_000));

    private WebhookVerifier Create(RecordingReplayCache cache, bool replay = true, TimeSpan? window = null)
    {
        var options = new WebhookVerificationOptions { EnableReplayProtection = replay };
        if (window is { } w)
        {
            options.ReplayWindow = w;
        }

        options.AddGitHub(Secret);
        return new WebhookVerifier(options, cache, _time);
    }

    private static WebhookRequest GitHubSigned(string delivery = "d1") =>
        TestSigning.Request(Body, (GitHubScheme.SignatureHeader, "sha256=" + TestSigning.HexHmac(Secret, Body)), (GitHubScheme.DeliveryHeader, delivery));

    [Fact]
    public async Task ValidDelivery_RegistersSchemePrefixedKeyOnce()
    {
        var cache = new RecordingReplayCache();
        var verifier = Create(cache);

        Assert.True((await verifier.VerifyAsync("GitHub", GitHubSigned("d1"))).IsValid);

        var call = Assert.Single(cache.Calls);
        Assert.Equal("github:d1", call.Key);
    }

    [Fact]
    public async Task ValidDelivery_ExpiryIsNowPlusReplayWindow()
    {
        var cache = new RecordingReplayCache();
        var verifier = Create(cache, window: TimeSpan.FromMinutes(7));

        Assert.True((await verifier.VerifyAsync("github", GitHubSigned())).IsValid);

        Assert.Equal(_time.GetUtcNow() + TimeSpan.FromMinutes(7), Assert.Single(cache.Calls).ExpiresAt);
    }

    [Fact]
    public async Task CancellationToken_IsForwardedToCache()
    {
        var cache = new RecordingReplayCache();
        var verifier = Create(cache);
        using var cts = new CancellationTokenSource();

        Assert.True((await verifier.VerifyAsync("github", GitHubSigned(), cts.Token)).IsValid);

        Assert.Equal(cts.Token, Assert.Single(cache.Calls).Token);
    }

    [Fact]
    public async Task NoMessageId_CacheNotCalled()
    {
        var cache = new RecordingReplayCache();
        var verifier = Create(cache);
        var request = TestSigning.Request(Body, (GitHubScheme.SignatureHeader, "sha256=" + TestSigning.HexHmac(Secret, Body)));

        Assert.True((await verifier.VerifyAsync("github", request)).IsValid);

        Assert.Empty(cache.Calls);
    }

    [Fact]
    public async Task InvalidSignature_CacheNotCalled()
    {
        var cache = new RecordingReplayCache();
        var verifier = Create(cache);
        var forged = TestSigning.Request(Body, (GitHubScheme.SignatureHeader, "sha256=" + TestSigning.HexHmac("wrong", Body)), (GitHubScheme.DeliveryHeader, "d1"));

        Assert.False((await verifier.VerifyAsync("github", forged)).IsValid);

        Assert.Empty(cache.Calls);
    }

    [Fact]
    public async Task ReplayProtectionDisabled_CacheNotCalled()
    {
        var cache = new RecordingReplayCache();
        var verifier = Create(cache, replay: false);

        Assert.True((await verifier.VerifyAsync("github", GitHubSigned())).IsValid);

        Assert.Empty(cache.Calls);
    }

    [Fact]
    public async Task UnknownScheme_CacheNotCalled()
    {
        var cache = new RecordingReplayCache();
        var verifier = Create(cache);

        Assert.Equal(WebhookFailureReason.UnknownScheme, (await verifier.VerifyAsync("nope", GitHubSigned())).FailureReason);

        Assert.Empty(cache.Calls);
    }

    [Fact]
    public async Task CacheReturnsFalse_ResultIsReplayedWithoutMessageId()
    {
        var cache = new RecordingReplayCache { Result = false };
        var verifier = Create(cache);

        var result = await verifier.VerifyAsync("github", GitHubSigned());

        Assert.False(result.IsValid);
        Assert.Equal(WebhookFailureReason.Replayed, result.FailureReason);
        Assert.Null(result.MessageId);
        Assert.False(string.IsNullOrWhiteSpace(result.Detail));
    }

    [Fact]
    public async Task CacheThrows_ExceptionPropagates()
    {
        // Fail closed: a broken store must surface as an error, never as an accepted delivery.
        var cache = new RecordingReplayCache { Exception = new InvalidOperationException("store down") };
        var verifier = Create(cache);

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => verifier.VerifyAsync("github", GitHubSigned()).AsTask());

        Assert.Equal("store down", ex.Message);
    }

    [Fact]
    public async Task SameIdUnderTwoSchemes_UsesDifferentKeys()
    {
        var cache = new RecordingReplayCache();
        var options = new WebhookVerificationOptions()
            .AddGitHub(Secret)
            .AddGenericHmac(new GenericHmacOptions { Name = "shop", IdHeader = "X-Id" }, Secret);
        var verifier = new WebhookVerifier(options, cache, _time);

        var github = TestSigning.Request(Body, (GitHubScheme.SignatureHeader, "sha256=" + TestSigning.HexHmac(Secret, Body)), (GitHubScheme.DeliveryHeader, "42"));
        var shop = TestSigning.Request(Body, ("X-Signature", TestSigning.HexHmac(Secret, Body)), ("X-Id", "42"));

        Assert.True((await verifier.VerifyAsync("github", github)).IsValid);
        Assert.True((await verifier.VerifyAsync("shop", shop)).IsValid);

        Assert.Equal(["github:42", "shop:42"], cache.Calls.Select(c => c.Key));
    }

    [Fact]
    public async Task NullArguments_Throw()
    {
        var verifier = Create(new RecordingReplayCache());

        await Assert.ThrowsAsync<ArgumentNullException>(() => verifier.VerifyAsync(null!, GitHubSigned()).AsTask());
        await Assert.ThrowsAsync<ArgumentNullException>(() => verifier.VerifyAsync("github", null!).AsTask());
    }

    private sealed record Call(string Key, DateTimeOffset ExpiresAt, CancellationToken Token);

    private sealed class RecordingReplayCache : IReplayCache
    {
        public List<Call> Calls { get; } = [];

        public bool Result { get; init; } = true;

        public Exception? Exception { get; init; }

        public ValueTask<bool> TryRegisterAsync(string key, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
        {
            Calls.Add(new Call(key, expiresAt, cancellationToken));
            if (Exception is not null)
            {
                throw Exception;
            }

            return ValueTask.FromResult(Result);
        }
    }
}
