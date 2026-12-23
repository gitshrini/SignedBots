namespace SignedBots;

/// <summary>The overall answer for a request.</summary>
public enum BotStatus
{
    /// <summary>The request carries no bot signature.</summary>
    NotSigned,

    /// <summary>At least one signature is valid and comes from a trusted agent.</summary>
    Verified,

    /// <summary>The request is signed, but no signature could be accepted.</summary>
    Rejected,

    /// <summary>No signature was accepted, and at least one could not be checked because its keys were unavailable.</summary>
    Undetermined,
}

/// <summary>The answer for one signature on a request.</summary>
/// <param name="Label">The signature's label in the <c>Signature-Input</c> header.</param>
/// <param name="Reason">Null if the signature is valid. Otherwise one of <see cref="Reasons"/>.</param>
/// <param name="Agent">The address the signer gave for itself. Trust it only when <see cref="IsValid"/> is true.</param>
/// <param name="KeyId">The key the signer named.</param>
/// <param name="Covered">What the signature protects, such as <c>@authority</c> or <c>@path</c>.</param>
public sealed record SignatureResult(string Label, string? Reason, string? Agent, string? KeyId, IReadOnlyList<string> Covered)
{
    /// <summary>True if the signature is valid and comes from a trusted agent.</summary>
    public bool IsValid => Reason is null;
}

/// <summary>The answer for a request, with one entry for each bot signature it carries.</summary>
/// <param name="Status">The overall answer.</param>
/// <param name="Signatures">Every bot signature on the request, checked separately.</param>
public sealed record BotResult(BotStatus Status, IReadOnlyList<SignatureResult> Signatures)
{
    /// <summary>The verified agent's address, or null.</summary>
    public string? Agent => Signatures.FirstOrDefault(s => s.IsValid)?.Agent;
}

/// <summary>Why a signature was not accepted. The values are shared by every language version.</summary>
public static class Reasons
{
#pragma warning disable CS1591 // The names describe themselves.
    public const string Malformed = "malformed";
    public const string TooManySignatures = "too_many_signatures";
    public const string MissingParameter = "missing_parameter";
    public const string NotYetValid = "not_yet_valid";
    public const string Expired = "expired";
    public const string LifetimeTooLong = "lifetime_too_long";
    public const string HostNotCovered = "host_not_covered";
    public const string AgentInvalid = "agent_invalid";
    public const string AgentNotCovered = "agent_not_covered";
    public const string AgentNotTrusted = "agent_not_trusted";
    public const string UnsupportedComponent = "unsupported_component";
    public const string TooManyComponents = "too_many_components";
    public const string MissingComponent = "missing_component";
    public const string DirectoryUnavailable = "directory_unavailable";
    public const string KeyNotFound = "key_not_found";
    public const string AlgorithmMismatch = "algorithm_mismatch";
    public const string BadSignature = "bad_signature";
#pragma warning restore CS1591
}
