namespace SignedBots;

/// <summary>The named values that a signature carries. A value of the wrong type counts as missing.</summary>
internal readonly struct SignatureParameters(Member input)
{
    private readonly IReadOnlyList<KeyValuePair<string, object>> _values = input.Parameters;

    public long? Created => Get("created") as long?;

    public long? Expires => Get("expires") as long?;

    public string? KeyId => Get("keyid") as string;

    public string? Tag => Get("tag") as string;

    /// <summary>True if the signature names no algorithm, or names this one.</summary>
    public bool Allows(string algorithm) => Get("alg") is not { } named || named as string == algorithm;

    private object? Get(string name)
    {
        foreach (var (key, value) in _values)
        {
            if (key == name)
            {
                return value;
            }
        }

        return null;
    }
}
