using Xunit;

namespace SignedBots.Tests;

public class KeyListTests
{
    private static readonly Case Signed = Case.Named("ed25519");

    private static async Task<BotStatus> Check(BotVerifier verifier) =>
        (await verifier.VerifyAsync(Signed.ToRequest(), TestContext.Current.CancellationToken)).Status;

    [Theory]
    [InlineData(null, 299, 1)]
    [InlineData("max-age=60", 59, 1)]
    [InlineData("max-age=60", 60, 2)]
    [InlineData("public, max-age=0", 4, 1)]
    [InlineData("no-store", 5, 2)]
    [InlineData("max-age=99999999", 299, 1)]
    public async Task Keys_are_kept_for_the_right_time(string? cacheControl, int seconds, int fetches)
    {
        var site = new FakeSite(Signed, cacheControl);
        var verifier = new BotVerifier(Signed.ToOptions(), site, site);
        Assert.Equal(BotStatus.Verified, await Check(verifier));
        site.Now += seconds;
        Assert.Equal(BotStatus.Verified, await Check(verifier));
        Assert.Equal(fetches, site.Fetches);
    }

    [Fact]
    public async Task An_unlisted_key_causes_one_fetch_a_minute()
    {
        var site = new FakeSite(Case.Named("key not listed"));
        var verifier = new BotVerifier(Signed.ToOptions(), site, site);
        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(BotStatus.Rejected, await Check(verifier));
        }

        Assert.Equal(1, site.Fetches);
        site.Now += 60;
        site.Directories = Signed.Directories;
        Assert.Equal(BotStatus.Verified, await Check(verifier));
        Assert.Equal(2, site.Fetches);
    }

    [Fact]
    public async Task A_failed_fetch_is_retried_after_a_minute()
    {
        var site = new FakeSite(Signed) { Up = false };
        var verifier = new BotVerifier(Signed.ToOptions(), site, site);
        Assert.Equal(BotStatus.Undetermined, await Check(verifier));
        site.Up = true;
        Assert.Equal(BotStatus.Undetermined, await Check(verifier));
        site.Now += 60;
        Assert.Equal(BotStatus.Verified, await Check(verifier));
    }

    [Fact]
    public async Task A_caller_that_hangs_up_does_not_cause_another_fetch()
    {
        using var caller = new CancellationTokenSource();
        var fetcher = new SlowFetcher(caller);
        var verifier = new BotVerifier(Signed.ToOptions(), fetcher, new FakeSite(Signed));
        await verifier.VerifyAsync(Signed.ToRequest(), caller.Token);
        Assert.Equal(BotStatus.Undetermined, await Check(verifier));
        Assert.Equal(1, fetcher.Fetches);
    }

    /// <summary>The caller hangs up while this fetch is running.</summary>
    private sealed class SlowFetcher(CancellationTokenSource caller) : IDirectoryFetcher
    {
        public int Fetches { get; private set; }

        public async Task<DirectoryResponse?> FetchAsync(Uri address, CancellationToken cancellationToken)
        {
            Fetches++;
            await caller.CancelAsync();
            cancellationToken.ThrowIfCancellationRequested();
            return null;
        }
    }

    [Theory]
    [InlineData("http://bot.example")]
    [InlineData("bot.example")]
    [InlineData("https://bot.example?x")]
    [InlineData("https://a@b.example")]
    public void Bad_trusted_addresses_are_refused(string address)
    {
        var site = new FakeSite(Signed);
        var options = new BotVerifierOptions { TrustedAgents = { address } };
        Assert.Throws<ArgumentException>(() => new BotVerifier(options, site, site));
    }
}
