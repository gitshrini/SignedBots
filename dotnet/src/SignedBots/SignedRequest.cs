namespace SignedBots;

/// <summary>The parts of an HTTP request that a signature can cover, as they were sent on the wire.</summary>
public sealed class SignedRequest
{
    /// <summary>Creates a request.</summary>
    /// <param name="method">The method, such as <c>GET</c>.</param>
    /// <param name="scheme"><c>https</c> or <c>http</c>, as the client saw it.</param>
    /// <param name="authority">The host the client asked for, with its port if one was sent.</param>
    /// <param name="target">
    /// The raw path and query. Pass it exactly as received: a decoded or cleaned path gives a different signature.
    /// Pass null if the raw value is not available, and signatures that cover the path will be refused.
    /// </param>
    /// <param name="headers">Every header line, in the order received.</param>
    public SignedRequest(string method, string scheme, string authority, string? target, IEnumerable<KeyValuePair<string, string>> headers)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(scheme);
        ArgumentNullException.ThrowIfNull(authority);
        ArgumentNullException.ThrowIfNull(headers);
        Method = method;
        Scheme = scheme.ToLowerInvariant();
        Authority = NormalizeAuthority(authority, Scheme);
        Target = target is ['/', ..] ? target : null;
        foreach (var (name, value) in headers)
        {
            var key = name.ToLowerInvariant();
            var trimmed = value.Trim(' ', '\t');
            _headers[key] = _headers.TryGetValue(key, out var existing) ? existing + ", " + trimmed : trimmed;
        }
    }

    private readonly Dictionary<string, string> _headers = new(StringComparer.Ordinal);

    internal string Method { get; }

    internal string Scheme { get; }

    internal string Authority { get; }

    internal string? Target { get; }

    internal string? Header(string name) => _headers.GetValueOrDefault(name);

    internal static string NormalizeAuthority(string authority, string scheme)
    {
        var value = authority.ToLowerInvariant();
        var port = scheme == "https" ? ":443" : ":80";
        return value.EndsWith(port, StringComparison.Ordinal) ? value[..^port.Length] : value;
    }
}
