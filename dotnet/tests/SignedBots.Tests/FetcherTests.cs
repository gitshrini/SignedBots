using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Xunit;

namespace SignedBots.Tests;

public class FetcherTests
{
    private static async Task<DirectoryResponse?> Fetch(string path)
    {
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        await using var app = builder.Build();
        app.MapGet("/keys", (HttpContext c) =>
        {
            c.Response.Headers["X-Note"] = new(["one", "two"]);
            return "xxxxxxxxxx";
        });
        app.MapGet("/moved", () => Results.Redirect("/keys"));
        app.MapGet("/large", () => new string('x', 70_000));
        await app.StartAsync(TestContext.Current.CancellationToken);
        using var fetcher = new HttpDirectoryFetcher();
        return await fetcher.FetchAsync(new Uri(app.Urls.First() + path), TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Reads_the_status_headers_and_body()
    {
        var response = await Fetch("/keys");
        Assert.Equal((200, "one, two", 10), (response!.Status, response.Headers["x-note"], response.Body.Length));
    }

    [Fact]
    public async Task Does_not_follow_a_redirect() => Assert.Equal(302, (await Fetch("/moved"))!.Status);

    [Fact]
    public async Task Refuses_a_large_list() => Assert.Null(await Fetch("/large"));

    [Fact]
    public async Task An_unreachable_server_is_not_an_error()
    {
        using var fetcher = new HttpDirectoryFetcher();
        Assert.Null(await fetcher.FetchAsync(new Uri("http://127.0.0.1:1/keys"), TestContext.Current.CancellationToken));
    }
}
