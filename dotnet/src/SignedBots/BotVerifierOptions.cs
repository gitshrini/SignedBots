namespace SignedBots;

/// <summary>Settings for <see cref="BotVerifier"/>.</summary>
public sealed class BotVerifierOptions
{
    /// <summary>
    /// The agents to accept, by their <c>https</c> address, such as <c>https://bot.example</c>.
    /// Keys are only ever fetched from these addresses, so a caller cannot make the server contact another host.
    /// </summary>
    public ICollection<string> TrustedAgents { get; } = [];

    /// <summary>The longest time allowed between a signature's creation and expiry. Defaults to 24 hours.</summary>
    public TimeSpan MaxLifetime { get; set; } = TimeSpan.FromHours(24);

    /// <summary>How far a signer's clock may be ahead of this one. Defaults to 30 seconds.</summary>
    public TimeSpan ClockSkew { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Accepts the older single-string <c>Signature-Agent</c> header. On by default, because some live bots still
    /// send it. The signature must cover the header either way.
    /// </summary>
    public bool AllowLegacyAgentHeader { get; set; } = true;

    /// <summary>Only accepts a key list whose response is signed by the key in use. Off by default.</summary>
    public bool RequireSignedDirectory { get; set; }

    /// <summary>The most bot signatures to check on one request. Defaults to 4.</summary>
    public int MaxSignatures { get; set; } = 4;
}
