using System.Text;
using System.Text.Json;
using Xunit;

namespace SignedBots.Tests;

public sealed record CaseOptions(string[] TrustedAgents, long? MaxLifetimeSeconds, bool? AllowLegacyAgentHeader, bool RequireSignedDirectory);

public sealed record CaseRequest(string Method, string Scheme, string Authority, string? Target, string[][] Headers);

public sealed record CaseDirectory(int Status, Dictionary<string, string> Headers, string Body);

public sealed record CaseExpected(string Status, string?[] Reasons);

public sealed record Case(
    string Name, long Now, CaseOptions Options, CaseRequest Request, Dictionary<string, CaseDirectory> Directories, CaseExpected Expected)
{
    public static IReadOnlyList<Case> All { get; } =
    [
        .. Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "vectors"), "*.json")
            .SelectMany(f => JsonSerializer.Deserialize<Case[]>(File.ReadAllText(f), JsonSerializerOptions.Web)!),
    ];

    public static Case Named(string name) => All.Single(c => c.Name == name);

    public SignedRequest ToRequest() =>
        new(Request.Method, Request.Scheme, Request.Authority, Request.Target, Request.Headers.Select(h => KeyValuePair.Create(h[0], h[1])));

    public BotVerifierOptions ToOptions()
    {
        var options = new BotVerifierOptions
        {
            AllowLegacyAgentHeader = Options.AllowLegacyAgentHeader ?? true,
            RequireSignedDirectory = Options.RequireSignedDirectory,
        };
        if (Options.MaxLifetimeSeconds is { } seconds)
        {
            options.MaxLifetime = TimeSpan.FromSeconds(seconds);
        }

        foreach (var agent in Options.TrustedAgents)
        {
            options.TrustedAgents.Add(agent);
        }

        return options;
    }
}

/// <summary>Serves a case's key lists, and counts how often it is asked.</summary>
public sealed class FakeSite(Case source, string? cacheControl = null) : TimeProvider, IDirectoryFetcher
{
    public Dictionary<string, CaseDirectory> Directories { get; set; } = source.Directories;

    public long Now { get; set; } = source.Now;

    public bool Up { get; set; } = true;

    public int Fetches { get; private set; }

    public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(Now);

    public Task<DirectoryResponse?> FetchAsync(Uri address, CancellationToken cancellationToken)
    {
        Fetches++;
        if (!Up || !Directories.TryGetValue(address.AbsoluteUri, out var found))
        {
            return Task.FromResult<DirectoryResponse?>(null);
        }

        var headers = new Dictionary<string, string>(found.Headers);
        if (cacheControl is not null)
        {
            headers["cache-control"] = cacheControl;
        }

        return Task.FromResult<DirectoryResponse?>(new(found.Status, headers, Encoding.UTF8.GetBytes(found.Body)));
    }
}

public class SharedCases
{
    public static TheoryData<string> Names => [.. Case.All.Select(c => c.Name)];

    [Theory]
    [MemberData(nameof(Names))]
    public async Task Gives_the_expected_answer(string name)
    {
        var test = Case.Named(name);
        var site = new FakeSite(test);
        var result = await new BotVerifier(test.ToOptions(), site, site).VerifyAsync(test.ToRequest(), TestContext.Current.CancellationToken);

        Assert.Equal(test.Expected.Status, JsonNamingPolicy.SnakeCaseLower.ConvertName(result.Status.ToString()));
        Assert.Equal(test.Expected.Reasons, result.Signatures.Select(s => s.Reason));
        Assert.Equal(test.Expected.Status == "verified", result.Agent is not null);
    }
}
