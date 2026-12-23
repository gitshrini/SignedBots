using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ApplicationParts;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SignedBots.AspNetCore;
using Xunit;

namespace SignedBots.Tests;

[ApiController]
public sealed class StockController : ControllerBase
{
    [HttpGet("/stock")]
    public string Get() => "stock";
}

/// <summary>Runs a real Kestrel server, because the raw request path only exists there.</summary>
public class AspNetCoreTests
{
    private static async Task<HttpResponseMessage> Send(string caseName, string path)
    {
        var test = Case.Named(caseName);
        var site = new FakeSite(test);
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddControllers().ConfigureApplicationPartManager(m => m.ApplicationParts.Add(new AssemblyPart(typeof(StockController).Assembly)));
        builder.Services.AddSingleton<TimeProvider>(site);
        builder.Services.AddSingleton<IDirectoryFetcher>(site);
        builder.Services.AddSignedBots(o => o.TrustedAgents.Add("https://bot.example"));

        await using var app = builder.Build();
        app.UseSignedBots();
        app.MapGet("/open", (HttpContext c) => c.GetSignedBot().Status.ToString());
        app.MapGet("/{**any}", (HttpContext c) => c.GetSignedBot().Agent).RequireSignedBot();
        app.MapControllers().RequireSignedBot();
        await app.StartAsync(TestContext.Current.CancellationToken);

        using var client = new HttpClient();
        var address = new Uri(app.Urls.First() + path, new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true });
        using var request = new HttpRequestMessage(HttpMethod.Get, address);
        request.Headers.Host = test.Request.Authority;
        foreach (var header in test.Request.Headers)
        {
            request.Headers.TryAddWithoutValidation(header[0], header[1]);
        }

        var response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        await response.Content.LoadIntoBufferAsync(TestContext.Current.CancellationToken);
        return response;
    }

    [Theory]
    [InlineData("ed25519", "/items")]
    [InlineData("escaped path is kept as sent", "/a%2Fb/../c")]
    public async Task A_signed_request_reaches_a_protected_endpoint(string name, string path)
    {
        using var response = await Send(name, path);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("https://bot.example", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData("/items")]
    [InlineData("/stock")]
    public async Task An_unsigned_request_is_refused(string path)
    {
        using var response = await Send("no signature", path);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("tag=\"web-bot-auth\"", response.Headers.GetValues("Accept-Signature").Single(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_signed_request_reaches_a_protected_controller()
    {
        using var response = await Send("ed25519", "/stock");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData("ed25519", "Verified")]
    [InlineData("no signature", "NotSigned")]
    [InlineData("expired", "Rejected")]
    public async Task An_open_endpoint_sees_the_answer(string name, string status)
    {
        using var response = await Send(name, "/open");
        Assert.Equal(status, await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }
}
