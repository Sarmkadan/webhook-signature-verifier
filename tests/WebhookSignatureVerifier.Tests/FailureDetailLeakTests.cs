using System.Globalization;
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
using WebhookSignatureVerifier.Caching;
using WebhookSignatureVerifier.Schemes;

namespace WebhookSignatureVerifier.Tests;

/// <summary>
/// Guards the promise on <see cref="WebhookVerificationResult.Detail"/> that it never contains secrets, expected or supplied
/// signatures, or the request body. Detail is copied into the ProblemDetails response that unauthenticated callers receive.
/// </summary>
public sealed class FailureDetailLeakTests
{
    private const string Secret = "sup3r-s3cret-VALUE";
    private const string WrongSecret = "not-the-secret-I-guessed";
    private const string Body = "{\"event\":\"invoice.paid\",\"amount\":4242}";
    private const string TamperedBody = "{\"event\":\"invoice.paid\",\"amount\":999999}";
    private const string InjectedValue = "<script>alert(1)</script>\r\nX-Injected: 1";
    private const long NowSeconds = 1_700_000_000;
    private const long OneHourSeconds = 3600;
    private const int Seed = 20261211;

    private static readonly byte[] StandardWebhooksKey = Encoding.ASCII.GetBytes("STANDARD-WEBHOOK-SECRET!");
    private static readonly string StandardWebhooksSecret = "whsec_" + Convert.ToBase64String(StandardWebhooksKey);

    private static readonly Subject[] Subjects =
    [
        new()
        {
            Name = "github",
            Secret = Secret,
            Key = Utf8(Secret),
            SignatureHeader = GitHubScheme.SignatureHeader,
            IdHeader = GitHubScheme.DeliveryHeader,
            Id = "delivery-7f3a",
            FormatSignature = (enc, _, _) => $"sha256={enc}",
            SignedText = (body, _, _) => body,
            Register = o => o.AddGitHub(Secret),
        },
        new()
        {
            Name = "stripe",
            Secret = Secret,
            Key = Utf8(Secret),
            SignatureHeader = StripeScheme.SignatureHeader,
            Timestamped = true,
            FormatSignature = (enc, ts, _) => $"t={ts},v1={enc}",
            SignedText = (body, ts, _) => $"{ts}.{body}",
            Register = o => o.AddStripe(Secret),
        },
        new()
        {
            Name = "slack",
            Secret = Secret,
            Key = Utf8(Secret),
            SignatureHeader = SlackScheme.SignatureHeader,
            TimestampHeader = SlackScheme.TimestampHeader,
            Timestamped = true,
            FormatSignature = (enc, _, _) => $"v0={enc}",
            SignedText = (body, ts, _) => $"v0:{ts}:{body}",
            Register = o => o.AddSlack(Secret),
        },
        new()
        {
            Name = "standard-webhooks",
            Secret = StandardWebhooksSecret,
            Key = StandardWebhooksKey,
            SignatureHeader = StandardWebhooksScheme.SignatureHeader,
            TimestampHeader = StandardWebhooksScheme.TimestampHeader,
            IdHeader = StandardWebhooksScheme.IdHeader,
            Id = "msg_2fX7Qd",
            Timestamped = true,
            Base64 = true,
            FormatSignature = (enc, _, _) => $"v1,{enc}",
            SignedText = (body, ts, id) => $"{id}.{ts}.{body}",
            Register = o => o.AddStandardWebhooks(StandardWebhooksSecret),
        },
        new()
        {
            Name = "generic-hmac",
            Secret = Secret,
            Key = Utf8(Secret),
            SignatureHeader = "X-Signature",
            TimestampHeader = "X-Timestamp",
            IdHeader = "X-Delivery-Id",
            Id = "evt_42",
            Timestamped = true,
            FormatSignature = (enc, _, _) => $"sha256={enc}",
            SignedText = (body, ts, _) => $"{ts}.{body}",
            Register = o => o.AddGenericHmac(
                new GenericHmacOptions
                {
                    Name = "generic-hmac",
                    SignatureHeader = "X-Signature",
                    SignaturePrefix = "sha256=",
                    Encoding = SignatureEncoding.Hex,
                    TimestampHeader = "X-Timestamp",
                    IdHeader = "X-Delivery-Id",
                },
                Secret),
        },
    ];

    public static TheoryData<string, string> UnitCases() => CasesFor(_ => true);

    /// <summary>The endpoints registered in <see cref="StartPipelineAsync"/>.</summary>
    public static TheoryData<string, string> HttpCases() => CasesFor(s => s.Name is "github" or "stripe");

    [Theory]
    [MemberData(nameof(UnitCases))]
    public async Task VerifyAsync_FailureDetail_LeaksNothingSensitive(string subjectName, string scenarioName)
    {
        var subject = SubjectNamed(subjectName);
        var scenario = ScenariosFor(subject).Single(s => s.Name == scenarioName);
        var time = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(NowSeconds));
        var options = new WebhookVerificationOptions();
        subject.Register(options);
        var verifier = new WebhookVerifier(options, new InMemoryReplayCache(time), time);

        var result = await verifier.VerifyAsync(subject.Name, TestSigning.Request(scenario.Body, scenario.Headers));

        var context = $"{subject.Name}/{scenario.Name}";
        Assert.False(result.IsValid, $"{context}: scenario was accepted.");
        Assert.NotEqual(WebhookFailureReason.None, result.FailureReason);
        AssertDetailClean(context, result.Detail, scenario.Needles);
    }

    [Theory]
    [MemberData(nameof(HttpCases))]
    public async Task MapWebhook_ProblemDetailsBody_LeaksNothingSensitive(string subjectName, string scenarioName)
    {
        var subject = SubjectNamed(subjectName);
        var scenario = ScenariosFor(subject).Single(s => s.Name == scenarioName);
        var context = $"{subject.Name}/{scenario.Name}";

        await using var app = await StartPipelineAsync();
        using var client = app.GetTestClient();
        var request = new HttpRequestMessage(HttpMethod.Post, $"/hooks/{subject.Name}")
        {
            Content = new ByteArrayContent(Encoding.UTF8.GetBytes(scenario.Body)),
        };
        foreach (var (name, value) in scenario.Headers)
        {
            Assert.True(request.Headers.TryAddWithoutValidation(name, value), $"{context}: header '{name}' was not added.");
        }

        var response = await client.SendAsync(request);

        Assert.False(response.IsSuccessStatusCode, $"{context}: request was not rejected.");
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var raw = await response.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(raw);

        // Decode every top-level string so escaped characters (for example < for '<') are checked as written, not as JSON text.
        var decoded = new StringBuilder();
        foreach (var property in doc.RootElement.EnumerateObject())
        {
            if (property.Value.ValueKind == JsonValueKind.String)
            {
                decoded.Append(property.Value.GetString()).Append('\n');
            }
        }

        AssertDetailClean(context, doc.RootElement.GetProperty("detail").GetString(), scenario.Needles);
        AssertNoNeedles(context, "response body", raw, scenario.Needles);
        AssertNoNeedles(context, "decoded response", decoded.ToString(), scenario.Needles);
    }

    private static void AssertDetailClean(string context, string? detail, IEnumerable<(string Label, string Value)> needles)
    {
        Assert.False(string.IsNullOrEmpty(detail), $"{context}: Detail is empty.");
        var text = detail ?? string.Empty;
        Assert.True(text.Length < 300, $"{context}: Detail is {text.Length} characters long.");
        AssertNoNeedles(context, "Detail", text, needles);
    }

    private static void AssertNoNeedles(string context, string where, string text, IEnumerable<(string Label, string Value)> needles)
    {
        foreach (var (label, value) in needles)
        {
            Assert.False(text.Contains(value, StringComparison.Ordinal), $"{context}: {where} contains the {label}.");
        }
    }

    private static async Task<WebApplication> StartPipelineAsync()
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton<TimeProvider>(new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(NowSeconds)));
        builder.Services.AddWebhookVerification(o =>
        {
            o.AddGitHub(Secret).AddStripe(Secret);
        });
        var app = builder.Build();
        app.MapWebhook("/hooks/github", "github", () => Results.Ok());
        app.MapWebhook("/hooks/stripe", "stripe", () => Results.Ok());
        await app.StartAsync();
        return app;
    }

    private static TheoryData<string, string> CasesFor(Func<Subject, bool> filter)
    {
        var data = new TheoryData<string, string>();
        foreach (var subject in Subjects.Where(filter))
        {
            foreach (var scenario in ScenariosFor(subject))
            {
                data.Add(subject.Name, scenario.Name);
            }
        }

        return data;
    }

    private static Subject SubjectNamed(string name) => Subjects.Single(s => s.Name == name);

    private static List<Scenario> ScenariosFor(Subject s)
    {
        var ts = NowSeconds.ToString(CultureInfo.InvariantCulture);
        var staleTs = (NowSeconds - OneHourSeconds).ToString(CultureInfo.InvariantCulture);
        var id = s.Id;
        var validSig = s.Mac(s.Key, Body, ts, id);
        var validEncoded = s.Encode(validSig);
        var scenarios = new List<Scenario>();

        var wrongKey = Utf8(WrongSecret);
        var wrongSig = s.Mac(wrongKey, Body, ts, id);
        var wrongNeedles = NeedlesFor(s, Body, ts, id, wrongSig);
        wrongNeedles.Add(("wrong secret", WrongSecret));
        AddBytes(wrongNeedles, "wrong secret bytes", wrongKey);
        scenarios.Add(new Scenario("wrong-secret", Headers(s, s.Encode(wrongSig), ts, id), Body, wrongNeedles));

        scenarios.Add(new Scenario(
            "tampered-body",
            Headers(s, validEncoded, ts, id),
            TamperedBody,
            NeedlesFor(s, TamperedBody, ts, id, validSig)));

        scenarios.Add(new Scenario(
            "missing-signature-header",
            Headers(s, validEncoded, ts, id).Where(h => h.Name != s.SignatureHeader).ToArray(),
            Body,
            NeedlesFor(s, Body, ts, id, validSig)));

        var right = Pattern(32);
        scenarios.Add(new Scenario(
            "malformed-signature-right-length",
            Headers(s, s.Encode(right), ts, id),
            Body,
            NeedlesFor(s, Body, ts, id, right)));

        var wrong = Pattern(5);
        scenarios.Add(new Scenario(
            "malformed-signature-wrong-length",
            Headers(s, s.Encode(wrong), ts, id),
            Body,
            NeedlesFor(s, Body, ts, id, wrong)));

        if (s.Timestamped)
        {
            var staleSig = s.Mac(s.Key, Body, staleTs, id);
            scenarios.Add(new Scenario(
                "timestamp-one-hour-old",
                Headers(s, s.Encode(staleSig), staleTs, id),
                Body,
                NeedlesFor(s, Body, staleTs, id, staleSig)));

            const string notNumeric = "not-a-number";
            var badSig = s.Mac(s.Key, Body, notNumeric, id);
            scenarios.Add(new Scenario(
                "timestamp-not-numeric",
                Headers(s, s.Encode(badSig), notNumeric, id),
                Body,
                NeedlesFor(s, Body, notNumeric, id, badSig)));
        }

        var truncated = validEncoded[..^8];
        var truncatedNeedles = NeedlesFor(s, Body, ts, id, validSig);
        truncatedNeedles.Add(("truncated signature text", truncated));
        scenarios.Add(new Scenario("truncated-signature", Headers(s, truncated, ts, id), Body, truncatedNeedles));

        var injectedNeedles = NeedlesFor(s, Body, ts, id, validSig);
        injectedNeedles.Add(("script tag", "<script>"));
        injectedNeedles.Add(("CRLF", "\r\n"));
        injectedNeedles.Add(("injected header name", "X-Injected"));
        injectedNeedles.Add(("raw header value", InjectedValue));
        scenarios.Add(new Scenario("header-injection-crlf-script", Headers(s, InjectedValue, ts, id), Body, injectedNeedles));

        return scenarios;
    }

    private static (string Name, string Value)[] Headers(Subject s, string encoded, string ts, string id)
    {
        var headers = new List<(string Name, string Value)> { (s.SignatureHeader, s.FormatSignature(encoded, ts, id)) };
        if (s.TimestampHeader is not null)
        {
            headers.Add((s.TimestampHeader, ts));
        }

        if (s.IdHeader is not null)
        {
            headers.Add((s.IdHeader, id));
        }

        return [.. headers];
    }

    /// <summary>Material that must never appear in Detail: the secret, the HMAC the server expects, and the signature the caller sent.</summary>
    private static List<(string Label, string Value)> NeedlesFor(Subject s, string sentBody, string ts, string id, byte[]? supplied)
    {
        var needles = new List<(string Label, string Value)> { ("configured secret", s.Secret) };
        AddBytes(needles, "secret bytes", s.Key);
        AddBytes(needles, "expected HMAC for the sent request", s.Mac(s.Key, sentBody, ts, id));
        AddBytes(needles, "expected HMAC for the signed body", s.Mac(s.Key, Body, ts, id));
        needles.Add(("signed body text", Body));
        needles.Add(("sent body text", sentBody));
        if (supplied is not null)
        {
            AddBytes(needles, "supplied signature", supplied);
        }

        return needles;
    }

    private static void AddBytes(List<(string Label, string Value)> needles, string label, byte[] bytes)
    {
        needles.Add(($"{label} (hex)", Convert.ToHexStringLower(bytes)));
        needles.Add(($"{label} (HEX)", Convert.ToHexString(bytes)));
        needles.Add(($"{label} (base64)", Convert.ToBase64String(bytes)));
    }

    /// <summary>Deterministic stand-in for a random signature, so failures reproduce.</summary>
    private static byte[] Pattern(int length)
    {
        var bytes = new byte[length];
        new Random(Seed + length).NextBytes(bytes);
        return bytes;
    }

    private static byte[] Utf8(string text) => Encoding.UTF8.GetBytes(text);

    private sealed class Subject
    {
        public required string Name { get; init; }

        /// <summary>The secret string as configured on the verifier.</summary>
        public required string Secret { get; init; }

        /// <summary>The bytes the scheme keys its HMAC with.</summary>
        public required byte[] Key { get; init; }

        public required string SignatureHeader { get; init; }

        public string? TimestampHeader { get; init; }

        public string? IdHeader { get; init; }

        public string Id { get; init; } = string.Empty;

        /// <summary>True when the scheme checks a signed timestamp; Stripe carries it inside the signature header.</summary>
        public bool Timestamped { get; init; }

        public bool Base64 { get; init; }

        public required Func<string, string, string, string> FormatSignature { get; init; }

        public required Func<string, string, string, string> SignedText { get; init; }

        public required Action<WebhookVerificationOptions> Register { get; init; }

        public string Encode(byte[] bytes) => Base64 ? Convert.ToBase64String(bytes) : Convert.ToHexStringLower(bytes);

        public byte[] Mac(byte[] key, string body, string ts, string id) => HMACSHA256.HashData(key, Utf8(SignedText(body, ts, id)));
    }

    private sealed record Scenario(string Name, (string Name, string Value)[] Headers, string Body, List<(string Label, string Value)> Needles);
}
