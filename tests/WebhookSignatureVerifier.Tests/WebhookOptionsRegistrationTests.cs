using Microsoft.Extensions.Time.Testing;
using WebhookSignatureVerifier.Caching;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

public class WebhookOptionsRegistrationTests
{
    private readonly FakeTimeProvider _time = new();

    private WebhookVerifier Create(WebhookVerificationOptions options) =>
        new(options, new InMemoryReplayCache(_time), _time);

    private static WebhookRequest Signed(string delivery = "d1") =>
        TestSigning.Request("{}", (GitHubScheme.SignatureHeader, "sha256=" + TestSigning.HexHmac("s", "{}")), (GitHubScheme.DeliveryHeader, delivery));

    [Fact]
    public void AddScheme_DuplicateDifferentCase_Throws()
    {
        var options = new WebhookVerificationOptions().AddGitHub("a");
        var ring = WebhookSecretRing.FromUtf8("b");

        Assert.Throws<InvalidOperationException>(() => options.AddScheme(new GenericHmacScheme(new GenericHmacOptions { Name = "GITHUB" }), ring));
    }

    [Fact]
    public void AddHelpers_ReturnSameInstanceForChaining()
    {
        var options = new WebhookVerificationOptions();

        Assert.Same(options, options.AddGitHub("a"));
        Assert.Same(options, options.AddStripe("a"));
        Assert.Same(options, options.AddSlack("a"));
        Assert.Same(options, options.AddStandardWebhooks("c2VjcmV0"));
        Assert.Same(options, options.AddGenericHmac(new GenericHmacOptions { Name = "hmac-a" }, "a"));
        Assert.Same(options, options.AddScheme(new GenericHmacScheme(new GenericHmacOptions { Name = "hmac-b" }), WebhookSecretRing.FromUtf8("a")));
    }

    [Fact]
    public void AddGitHub_NoSecrets_Throws()
    {
        Assert.Throws<ArgumentException>(() => new WebhookVerificationOptions().AddGitHub());
    }

    [Fact]
    public void AddGitHub_EmptyStringSecret_Throws()
    {
        Assert.Throws<ArgumentException>(() => new WebhookVerificationOptions().AddGitHub(""));
    }

    [Fact]
    public void AddGitHub_NullArray_Throws()
    {
        Assert.Throws<ArgumentNullException>(() => new WebhookVerificationOptions().AddGitHub((string[])null!));
    }

    [Fact]
    public void AddStandardWebhooks_InvalidBase64_Throws()
    {
        Assert.Throws<ArgumentException>(() => new WebhookVerificationOptions().AddStandardWebhooks("not base64!"));
    }

    [Fact]
    public void AddScheme_NullScheme_And_NullRing_Throw()
    {
        var options = new WebhookVerificationOptions();

        Assert.Throws<ArgumentNullException>(() => options.AddScheme(null!, WebhookSecretRing.FromUtf8("a")));
        Assert.Throws<ArgumentNullException>(() => options.AddScheme(new StripeScheme(), null!));
    }

    [Fact]
    public void Verifier_HasScheme_IsCaseInsensitive()
    {
        var verifier = Create(new WebhookVerificationOptions().AddGitHub("s"));

        Assert.True(verifier.HasScheme("GITHUB"));
        Assert.True(verifier.HasScheme("github"));
        Assert.True(verifier.HasScheme("GitHub"));
        Assert.False(verifier.HasScheme("git"));
    }

    [Fact]
    public async Task Verifier_SchemeAddedAfterConstruction_IsNotVisible()
    {
        // WebhookVerifier snapshots Options.Registrations in its constructor; later AddX calls do not reach it.
        var options = new WebhookVerificationOptions().AddGitHub("s");
        var verifier = Create(options);

        options.AddStripe("s");

        Assert.False(verifier.HasScheme("stripe"));
        var result = await verifier.VerifyAsync("stripe", TestSigning.Request("{}"));
        Assert.Equal(WebhookFailureReason.UnknownScheme, result.FailureReason);
    }

    [Fact]
    public async Task Verifier_OptionsPropertiesAreReadLive()
    {
        // WebhookVerifier reads Options on every call, so property changes after construction take effect.
        var options = new WebhookVerificationOptions().AddGitHub("s");
        var verifier = Create(options);
        Assert.True((await verifier.VerifyAsync("github", Signed())).IsValid);

        options.EnableReplayProtection = false;

        Assert.True((await verifier.VerifyAsync("github", Signed())).IsValid);
    }

    [Fact]
    public async Task Verifier_NullArguments_Throw()
    {
        var options = new WebhookVerificationOptions().AddGitHub("s");
        var cache = new InMemoryReplayCache(_time);

        Assert.Throws<ArgumentNullException>(() => new WebhookVerifier(null!, cache, _time));
        Assert.Throws<ArgumentNullException>(() => new WebhookVerifier(options, null!, _time));
        Assert.Throws<ArgumentNullException>(() => new WebhookVerifier(options, cache, null!));

        var verifier = Create(options);
        await Assert.ThrowsAsync<ArgumentNullException>(() => verifier.VerifyAsync(null!, Signed()).AsTask());
        await Assert.ThrowsAsync<ArgumentNullException>(() => verifier.VerifyAsync("github", null!).AsTask());
    }

    [Fact]
    public void AddGenericHmac_UsesConfiguredName()
    {
        var verifier = Create(new WebhookVerificationOptions().AddGenericHmac(new GenericHmacOptions { Name = "acme" }, "s"));

        Assert.True(verifier.HasScheme("acme"));
        Assert.False(verifier.HasScheme("hmac"));
    }
}
