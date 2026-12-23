using System.Text.RegularExpressions;

namespace SignedBots;

/// <summary>Checks which bot sent a request, using the signature that the bot put on it.</summary>
/// <remarks>
/// A valid signature proves who sent the request. It does not mean the request should be allowed,
/// and it does not stop the same request being sent again before the signature expires.
/// </remarks>
public sealed partial class BotVerifier
{
    /// <summary>The tag that marks a signature as identifying a bot.</summary>
    public const string Tag = "web-bot-auth";

    private readonly BotVerifierOptions _options;
    private readonly TimeProvider _clock;
    private readonly KeyDirectory _directory;
    private readonly HashSet<string> _trusted = new(StringComparer.Ordinal);

    /// <summary>Creates a verifier. Keep one for the life of the app, because it remembers each agent's keys.</summary>
    /// <exception cref="ArgumentException">A trusted agent's address is not a plain <c>https</c> address.</exception>
    public BotVerifier(BotVerifierOptions options, IDirectoryFetcher fetcher, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(fetcher);
        _options = options;
        _clock = clock ?? TimeProvider.System;
        _directory = new KeyDirectory(fetcher, _clock, options.RequireSignedDirectory);
        foreach (var agent in options.TrustedAgents)
        {
            _trusted.Add(ParseAgent(agent) ?? throw new ArgumentException($"'{agent}' is not a plain https address.", nameof(options)));
        }
    }

    /// <summary>Checks every bot signature on a request.</summary>
    public async Task<BotResult> VerifyAsync(SignedRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var inputHeader = request.Header("signature-input");
        var signatureHeader = request.Header("signature");
        if (inputHeader is null)
        {
            return new(BotStatus.NotSigned, []);
        }

        Dictionary<string, Member> inputs;
        Dictionary<string, Member> signatures;
        try
        {
            inputs = StructuredFieldParser.ParseDictionary(inputHeader);
            signatures = StructuredFieldParser.ParseDictionary(signatureHeader ?? "");
        }
        catch (FormatException)
        {
            return new(BotStatus.Rejected, [new("", Reasons.Malformed, null, null, [])]);
        }

        // Signatures made for another purpose are not this library's business.
        var ours = inputs.Where(i => new SignatureParameters(i.Value).Tag == Tag).ToList();
        if (ours.Count > _options.MaxSignatures)
        {
            return new(BotStatus.Rejected, [new("", Reasons.TooManySignatures, null, null, [])]);
        }

        var results = new List<SignatureResult>(ours.Count);
        foreach (var (label, input) in ours)
        {
            results.Add(await CheckAsync(request, label, input, signatures.GetValueOrDefault(label), cancellationToken).ConfigureAwait(false));
        }

        var status = results.Count == 0 ? BotStatus.NotSigned
            : results.Exists(r => r.IsValid) ? BotStatus.Verified
            : results.Exists(r => r.Reason == Reasons.DirectoryUnavailable) ? BotStatus.Undetermined
            : BotStatus.Rejected;
        return new(status, results);
    }

    private async Task<SignatureResult> CheckAsync(
        SignedRequest request, string label, Member input, Member? signature, CancellationToken cancellationToken)
    {
        var p = new SignatureParameters(input);
        var covered = input.List?.Select(StructuredFieldParser.Serialize).ToList() ?? [];
        string? agentText = null;
        SignatureResult Result(string? reason) => new(label, reason, agentText, p.KeyId, covered);

        if (input.List is null || signature?.Item?.Value is not byte[] bytes)
        {
            return Result(Reasons.Malformed);
        }

        if (p.Created is not { } created || p.Expires is not { } expires || p.KeyId is null)
        {
            return Result(Reasons.MissingParameter);
        }

        var now = _clock.GetUtcNow().ToUnixTimeSeconds();
        if (created > now + (long)_options.ClockSkew.TotalSeconds)
        {
            return Result(Reasons.NotYetValid);
        }

        if (expires <= now)
        {
            return Result(Reasons.Expired);
        }

        if (expires - created > (long)_options.MaxLifetime.TotalSeconds)
        {
            return Result(Reasons.LifetimeTooLong);
        }

        if (!covered.Contains("\"@authority\"") && !covered.Contains("\"@target-uri\""))
        {
            return Result(Reasons.HostNotCovered);
        }

        var (agent, component) = ReadAgent(request, label);
        if (agent is null)
        {
            return Result(Reasons.AgentInvalid);
        }

        agentText = agent;
        if (!covered.Contains(component!))
        {
            return Result(Reasons.AgentNotCovered);
        }

        if (!_trusted.Contains(agent))
        {
            return Result(Reasons.AgentNotTrusted);
        }

        // Keys are looked up last, so a request that fails a cheap check never causes a fetch.
        var (data, reason) = SignatureBase.Build(input, (name, qualifier) => SignatureBase.FromRequest(request, name, qualifier));
        if (data is null)
        {
            return Result(reason);
        }

        (var key, reason) = await _directory.FindAsync(agent, p.KeyId, cancellationToken).ConfigureAwait(false);
        if (key is null)
        {
            return Result(reason);
        }

        if (!p.Allows(key.Algorithm))
        {
            return Result(Reasons.AlgorithmMismatch);
        }

        return Result(key.Verify(data, bytes) ? null : Reasons.BadSignature);
    }

    private (string? Agent, string? Component) ReadAgent(SignedRequest request, string label)
    {
        if (request.Header("signature-agent") is not { } header)
        {
            return (null, null);
        }

        try
        {
            if (header.StartsWith('"'))
            {
                return _options.AllowLegacyAgentHeader && StructuredFieldParser.ParseItem(header) is { Value: string text, Parameters.Count: 0 }
                    ? (ParseAgent(text), "\"signature-agent\"")
                    : (null, null);
            }

            return StructuredFieldParser.ParseDictionary(header).GetValueOrDefault(label)?.Item is { Value: string value, Parameters.Count: 0 }
                ? (ParseAgent(value), $"\"signature-agent\";key=\"{label}\"")
                : (null, null);
        }
        catch (FormatException)
        {
            return (null, null);
        }
    }

    /// <summary>Returns the address in the one form used for comparison, or null if it is not a plain https address.</summary>
    private static string? ParseAgent(string text) =>
        !AgentPattern().IsMatch(text) || text.Contains("/.", StringComparison.Ordinal) ? null
        : text.IndexOf('/', "https://".Length) == text.Length - 1 ? text[..^1]
        : text;

    [GeneratedRegex(@"\Ahttps://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?\z", RegexOptions.CultureInvariant)]
    private static partial Regex AgentPattern();
}
