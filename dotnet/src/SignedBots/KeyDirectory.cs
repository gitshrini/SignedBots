using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;

namespace SignedBots;

/// <summary>What came back when an agent's key list was requested.</summary>
/// <param name="Status">The HTTP status code.</param>
/// <param name="Headers">The response headers, with lower-case names.</param>
/// <param name="Body">The response body.</param>
public sealed record DirectoryResponse(int Status, IReadOnlyDictionary<string, string> Headers, ReadOnlyMemory<byte> Body);

/// <summary>Fetches an agent's key list. Implementations must not follow redirects.</summary>
public interface IDirectoryFetcher
{
    /// <summary>Fetches the list. Returns null if the server cannot be reached.</summary>
    Task<DirectoryResponse?> FetchAsync(Uri address, CancellationToken cancellationToken);
}

/// <summary>Fetches key lists over HTTPS, with a time limit, a size limit and no redirects.</summary>
public sealed class HttpDirectoryFetcher : IDirectoryFetcher, IDisposable
{
    private const int MaxBytes = 64 * 1024;

    private readonly HttpClient _client = new(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false })
    {
        Timeout = TimeSpan.FromSeconds(5),
        MaxResponseContentBufferSize = MaxBytes,
    };

    /// <inheritdoc />
    public async Task<DirectoryResponse?> FetchAsync(Uri address, CancellationToken cancellationToken)
    {
        try
        {
            using var response = await _client.GetAsync(address, cancellationToken).ConfigureAwait(false);
            var headers = response.Headers.Concat(response.Content.Headers)
                .ToDictionary(h => h.Key.ToLowerInvariant(), h => string.Join(", ", h.Value), StringComparer.Ordinal);
            return new((int)response.StatusCode, headers, await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false));
        }
        catch (HttpRequestException)
        {
            return null;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return null;
        }
    }

    /// <inheritdoc />
    public void Dispose() => _client.Dispose();
}

/// <summary>Keeps each trusted agent's keys, and decides when to fetch them again.</summary>
internal sealed class KeyDirectory(IDirectoryFetcher fetcher, TimeProvider clock, bool requireSigned)
{
    public const string WellKnownPath = "/.well-known/http-message-signatures-directory";
    private const string MediaType = "application/http-message-signatures-directory+json";
    private const string DirectoryTag = "http-message-signatures-directory";
    private const int MaxKeys = 50;

    private static readonly TimeSpan DefaultAge = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan MaxAge = TimeSpan.FromHours(24);

    // Without a floor, junk signatures that name a trusted agent could make this server flood that agent.
    private static readonly TimeSpan MinAge = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan RetryAfterMiss = TimeSpan.FromMinutes(1);

    private readonly ConcurrentDictionary<string, Entry> _entries = new(StringComparer.Ordinal);

    public async Task<(VerificationKey? Key, string? Reason)> FindAsync(string agent, string keyId, CancellationToken cancellationToken)
    {
        var entry = _entries.GetOrAdd(agent, _ => new Entry());
        var state = entry.State;
        if (NeedsFetch(state, keyId))
        {
            await entry.Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                state = entry.State;
                if (NeedsFetch(state, keyId))
                {
                    // A caller that hangs up must not cancel the fetch. Otherwise nothing would be remembered, and
                    // repeated short requests could make this server flood the agent.
                    entry.State = state = await LoadAsync(agent).ConfigureAwait(false);
                }
            }
            finally
            {
                entry.Gate.Release();
            }
        }

        if (state!.Keys is null)
        {
            return (null, Reasons.DirectoryUnavailable);
        }

        return state.Keys.TryGetValue(keyId, out var key) ? (key, null) : (null, Reasons.KeyNotFound);
    }

    private bool NeedsFetch(State? state, string keyId)
    {
        if (state is null)
        {
            return true;
        }

        var age = clock.GetUtcNow() - state.FetchedAt;
        return age >= state.Lifetime || (state.Keys?.ContainsKey(keyId) == false && age >= RetryAfterMiss);
    }

    private async Task<State> LoadAsync(string agent)
    {
        // A bare host uses the standard location. An address with a path is the key list itself.
        var wellKnown = agent.IndexOf('/', "https://".Length) < 0;
        var address = new Uri(wellKnown ? agent + WellKnownPath : agent);
        var response = await fetcher.FetchAsync(address, CancellationToken.None).ConfigureAwait(false);
        var now = clock.GetUtcNow();
        var keys = response is { Status: 200 } && (!wellKnown || HasMediaType(response)) ? ReadKeys(response) : null;
        if (keys is null)
        {
            return new State(null, now, RetryAfterMiss);
        }

        if (requireSigned)
        {
            keys = SignedKeys(response!, address, keys, now);
        }

        return new State(keys, now, Lifetime(response!));
    }

    private static bool HasMediaType(DirectoryResponse response) =>
        response.Headers.TryGetValue("content-type", out var type)
        && type.Split(';')[0].Trim().Equals(MediaType, StringComparison.OrdinalIgnoreCase);

    private static Dictionary<string, VerificationKey>? ReadKeys(DirectoryResponse response)
    {
        try
        {
            using var json = JsonDocument.Parse(response.Body);
            if (json.RootElement.ValueKind != JsonValueKind.Object
                || !json.RootElement.TryGetProperty("keys", out var list)
                || list.ValueKind != JsonValueKind.Array)
            {
                return null;
            }

            var keys = new Dictionary<string, VerificationKey>(StringComparer.Ordinal);
            foreach (var jwk in list.EnumerateArray().Take(MaxKeys))
            {
                if (VerificationKey.FromJwk(jwk) is { } key)
                {
                    keys[key.Id] = key;
                }
            }

            return keys;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>Keeps only the keys that signed this response, which proves the agent holds their private halves.</summary>
    private static Dictionary<string, VerificationKey> SignedKeys(
        DirectoryResponse response, Uri address, Dictionary<string, VerificationKey> keys, DateTimeOffset now)
    {
        var proven = new Dictionary<string, VerificationKey>(StringComparer.Ordinal);
        try
        {
            var digest = response.Headers.GetValueOrDefault("content-digest");
            if (digest is null
                || !StructuredFieldParser.ParseDictionary(digest).TryGetValue("sha-256", out var member)
                || member.Item?.Value is not byte[] expected
                || !expected.AsSpan().SequenceEqual(SHA256.HashData(response.Body.Span)))
            {
                return proven;
            }

            var inputs = StructuredFieldParser.ParseDictionary(response.Headers.GetValueOrDefault("signature-input", ""));
            var signatures = StructuredFieldParser.ParseDictionary(response.Headers.GetValueOrDefault("signature", ""));
            var authority = SignedRequest.NormalizeAuthority(address.Authority, address.Scheme);
            foreach (var (label, input) in inputs)
            {
                var p = new SignatureParameters(input);
                if (input.List is null || p.Tag != DirectoryTag || p.KeyId is null
                    || p.Created is not { } created || p.Expires is not { } expires
                    || created > now.ToUnixTimeSeconds() || expires <= now.ToUnixTimeSeconds()
                    || !keys.TryGetValue(p.KeyId, out var key)
                    || !p.Allows(key.Algorithm)
                    || !signatures.TryGetValue(label, out var signature)
                    || signature.Item?.Value is not byte[] bytes)
                {
                    continue;
                }

                var covered = input.List.Select(StructuredFieldParser.Serialize).ToHashSet(StringComparer.Ordinal);
                if (!covered.Contains("\"@authority\";req") || !covered.Contains("\"content-digest\""))
                {
                    continue;
                }

                var (data, _) = SignatureBase.Build(input, (name, qualifier) => (name, qualifier) switch
                {
                    ("@authority", "req") => (authority, null),
                    (['@', ..], _) => (null, Reasons.UnsupportedComponent),
                    _ => SignatureBase.Field(response.Headers.GetValueOrDefault(name), qualifier),
                });
                if (data is not null && key.Verify(data, bytes))
                {
                    proven[key.Id] = key;
                }
            }
        }
        catch (FormatException)
        {
            proven.Clear();
        }

        return proven;
    }

    private static TimeSpan Lifetime(DirectoryResponse response)
    {
        var age = DefaultAge;
        foreach (var part in response.Headers.GetValueOrDefault("cache-control", "").Split(','))
        {
            var directive = part.Trim().ToLowerInvariant();
            if (directive is "no-store" or "no-cache")
            {
                return MinAge;
            }

            if (directive.StartsWith("max-age=", StringComparison.Ordinal)
                && uint.TryParse(directive.AsSpan(8), out var seconds))
            {
                age = TimeSpan.FromSeconds(seconds);
            }
        }

        return age < MinAge ? MinAge : age > MaxAge ? MaxAge : age;
    }

    private sealed record State(Dictionary<string, VerificationKey>? Keys, DateTimeOffset FetchedAt, TimeSpan Lifetime);

    private sealed class Entry
    {
        public SemaphoreSlim Gate { get; } = new(1, 1);

        public volatile State? State;
    }
}
