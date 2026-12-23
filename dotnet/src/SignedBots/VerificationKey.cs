using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace SignedBots;

/// <summary>A public key from an agent's key list.</summary>
internal sealed class VerificationKey
{
    private readonly Func<byte[], byte[], bool> _verify;

    private VerificationKey(string id, string algorithm, Func<byte[], byte[], bool> verify)
    {
        Id = id;
        Algorithm = algorithm;
        _verify = verify;
    }

    public string Id { get; }

    public string Algorithm { get; }

    public bool Verify(byte[] data, byte[] signature) => _verify(data, signature);

    /// <summary>Reads a JWK. Returns null for a key that is unusable, so one bad entry does not hide the others.</summary>
    public static VerificationKey? FromJwk(JsonElement jwk)
    {
        try
        {
            if (jwk.ValueKind != JsonValueKind.Object || (Text(jwk, "use") is { } use && use != "sig"))
            {
                return null;
            }

            var key = Text(jwk, "kty") switch
            {
                "OKP" when Text(jwk, "crv") == "Ed25519" => Ed25519(jwk),
                "RSA" => Rsa(jwk),
                "EC" when Text(jwk, "crv") == "P-256" => P256(jwk),
                _ => null,
            };
            return key is null || (Text(jwk, "kid") is { } kid && kid != key.Id) ? null : key;
        }
        catch (Exception e) when (e is FormatException or CryptographicException or ArgumentException or InvalidOperationException)
        {
            return null;
        }
    }

    private static VerificationKey? Ed25519(JsonElement jwk)
    {
        var (text, x) = Bytes(jwk, "x");
        if (x.Length != 32)
        {
            return null;
        }

        var key = new Ed25519PublicKeyParameters(x);
        return new(Thumbprint($$"""{"crv":"Ed25519","kty":"OKP","x":"{{text}}"}"""), "ed25519", (data, signature) =>
        {
            if (signature.Length != 64)
            {
                return false;
            }

            var signer = new Ed25519Signer();
            signer.Init(false, key);
            signer.BlockUpdate(data, 0, data.Length);
            return signer.VerifySignature(signature);
        });
    }

    private static VerificationKey? Rsa(JsonElement jwk)
    {
        var (nText, n) = Bytes(jwk, "n");
        var (eText, e) = Bytes(jwk, "e");
        if (n.Length is < 256 or > 1024 || n[0] == 0)
        {
            return null;
        }

        var parameters = new RSAParameters { Modulus = n, Exponent = e };
        using (RSA.Create(parameters))
        {
            // Creating the key once proves that the numbers are usable.
        }

        return new(Thumbprint($$"""{"e":"{{eText}}","kty":"RSA","n":"{{nText}}"}"""), "rsa-pss-sha512", (data, signature) =>
        {
            using var rsa = RSA.Create(parameters);
            return rsa.VerifyData(data, signature, HashAlgorithmName.SHA512, RSASignaturePadding.Pss);
        });
    }

    private static VerificationKey? P256(JsonElement jwk)
    {
        var (xText, x) = Bytes(jwk, "x");
        var (yText, y) = Bytes(jwk, "y");
        if (x.Length != 32 || y.Length != 32)
        {
            return null;
        }

        var parameters = new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = x, Y = y } };
        using (ECDsa.Create(parameters))
        {
            // Creating the key once proves that the point is on the curve.
        }

        return new(Thumbprint($$"""{"crv":"P-256","kty":"EC","x":"{{xText}}","y":"{{yText}}"}"""), "ecdsa-p256-sha256", (data, signature) =>
        {
            using var ecdsa = ECDsa.Create(parameters);
            return signature.Length == 64 && ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA256);
        });
    }

    private static string? Text(JsonElement jwk, string name) =>
        jwk.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static (string Text, byte[] Value) Bytes(JsonElement jwk, string name)
    {
        var text = Text(jwk, name) ?? throw new FormatException("Missing key field.");
        var value = Base64Url.DecodeFromChars(text);

        // The key ID is a hash of this text, so only one spelling of a key may be accepted.
        return Base64Url.EncodeToString(value) == text ? (text, value) : throw new FormatException("Non-canonical key field.");
    }

    private static string Thumbprint(string json) => Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(json)));
}
