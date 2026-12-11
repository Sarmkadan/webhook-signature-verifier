using Microsoft.Extensions.DependencyInjection;
using WebhookSignatureVerifier.AspNetCore;

namespace WebhookSignatureVerifier.Tests;

public class ServiceRegistrationCompositionTests
{
    [Fact]
    public void TwoCalls_BothSchemesAvailable()
    {
        var services = new ServiceCollection();
        services.AddWebhookVerification(o => o.AddGitHub("a"));
        services.AddWebhookVerification(o => o.AddStripe("b"));

        var verifier = services.BuildServiceProvider().GetRequiredService<WebhookVerifier>();

        Assert.True(verifier.HasScheme("github"));
        Assert.True(verifier.HasScheme("stripe"));
    }

    [Fact]
    public void TwoCalls_SingleOptionsDescriptor()
    {
        var services = new ServiceCollection();
        services.AddWebhookVerification(o => o.AddGitHub("a"));
        services.AddWebhookVerification(o => o.AddStripe("b"));

        Assert.Equal(1, services.Count(d => d.ServiceType == typeof(WebhookVerificationOptions)));
    }

    [Fact]
    public void TwoCalls_LimitsFromBothCallsApply()
    {
        var services = new ServiceCollection();
        services.AddWebhookVerification(o => { o.MaxBodyBytes = 10; o.AddGitHub("a"); });
        services.AddWebhookVerification(o => { o.ReplayWindow = TimeSpan.FromMinutes(1); o.AddStripe("b"); });

        var verifier = services.BuildServiceProvider().GetRequiredService<WebhookVerifier>();

        Assert.Equal(10, verifier.Options.MaxBodyBytes);
        Assert.Equal(TimeSpan.FromMinutes(1), verifier.Options.ReplayWindow);
    }

    [Fact]
    public void TwoCalls_SameScheme_Throws()
    {
        var services = new ServiceCollection();
        services.AddWebhookVerification(o => o.AddGitHub("a"));

        Assert.Throws<InvalidOperationException>(() => services.AddWebhookVerification(o => o.AddGitHub("b")));
    }
}
