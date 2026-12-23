using System.Text;

namespace SignedBots;

/// <summary>Rebuilds the exact text that the signer signed (RFC 9421, section 2.5).</summary>
internal static class SignatureBase
{
    // Each component can mean reading a whole header again, so a request must not be able to ask for thousands.
    private const int MaxComponents = 32;

    /// <summary>Returns the text to verify, or the reason it cannot be built.</summary>
    public static (byte[]? Data, string? Reason) Build(Member input, Func<string, string?, (string? Value, string? Reason)> resolve)
    {
        if (input.List!.Count > MaxComponents)
        {
            return (null, Reasons.TooManyComponents);
        }

        var sb = new StringBuilder();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var component in input.List)
        {
            if (component.Value is not string name || name.Length == 0)
            {
                return (null, Reasons.Malformed);
            }

            var id = StructuredFieldParser.Serialize(component);
            if (!seen.Add(id) || name == "@signature-params" || name.Any(char.IsAsciiLetterUpper))
            {
                return (null, Reasons.Malformed);
            }

            string? qualifier = null;
            foreach (var (key, value) in component.Parameters)
            {
                if (component.Parameters.Count != 1)
                {
                    return (null, Reasons.UnsupportedComponent);
                }

                qualifier = (key, value) switch
                {
                    ("key", string member) => "key:" + member,
                    ("req", true) => "req",
                    _ => null,
                };
                if (qualifier is null)
                {
                    return (null, Reasons.UnsupportedComponent);
                }
            }

            var (text, reason) = resolve(name, qualifier);
            if (reason is not null)
            {
                return (null, reason);
            }

            if (text!.AsSpan().IndexOfAny('\r', '\n') >= 0)
            {
                return (null, Reasons.Malformed);
            }

            sb.Append(id).Append(": ").Append(text).Append('\n');
        }

        sb.Append("\"@signature-params\": ").Append(StructuredFieldParser.Serialize(input));
        return (Encoding.Latin1.GetBytes(sb.ToString()), null);
    }

    public static (string? Value, string? Reason) FromRequest(SignedRequest request, string name, string? qualifier)
    {
        if (name[0] == '@')
        {
            if (qualifier is not null)
            {
                return (null, Reasons.UnsupportedComponent);
            }

            var query = request.Target?.IndexOf('?', StringComparison.Ordinal) ?? -1;
            var value = name switch
            {
                "@method" => request.Method,
                "@scheme" => request.Scheme,
                "@authority" => request.Authority.Length == 0 ? null : request.Authority,
                "@request-target" => request.Target,
                "@target-uri" => request.Target is null ? null : $"{request.Scheme}://{request.Authority}{request.Target}",
                "@path" => query < 0 ? request.Target : request.Target![..query],
                "@query" => request.Target is null ? null : query < 0 ? "?" : request.Target[query..],
                _ => "",
            };
            return value switch
            {
                "" => (null, Reasons.UnsupportedComponent),
                null => (null, Reasons.MissingComponent),
                _ => (value, null),
            };
        }

        return Field(request.Header(name), qualifier);
    }

    public static (string? Value, string? Reason) Field(string? header, string? qualifier)
    {
        if (qualifier == "req")
        {
            return (null, Reasons.UnsupportedComponent);
        }

        if (header is null)
        {
            return (null, Reasons.MissingComponent);
        }

        if (qualifier is null)
        {
            return (header, null);
        }

        try
        {
            return StructuredFieldParser.ParseDictionary(header).TryGetValue(qualifier["key:".Length..], out var member)
                ? (StructuredFieldParser.Serialize(member), null)
                : (null, Reasons.MissingComponent);
        }
        catch (FormatException)
        {
            return (null, Reasons.UnsupportedComponent);
        }
    }
}
