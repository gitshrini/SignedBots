"""Public keys from an agent's key list."""

from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature


@dataclass(frozen=True)
class VerificationKey:
    id: str
    algorithm: str
    _check: Callable[[bytes, bytes], None]

    def verify(self, data: bytes, signature: bytes) -> bool:
        try:
            self._check(data, signature)
        except (InvalidSignature, ValueError):
            return False
        return True


def key_from_jwk(jwk: Any) -> VerificationKey | None:
    """Reads a JWK. Returns None for an unusable key, so one bad entry does not hide the others."""
    if not isinstance(jwk, dict):
        return None
    use, kid = jwk.get("use"), jwk.get("kid")
    if isinstance(use, str) and use != "sig":
        return None
    try:
        match jwk.get("kty"), jwk.get("crv"):
            case "OKP", "Ed25519":
                key = _ed25519(jwk)
            case "RSA", _:
                key = _rsa(jwk)
            case "EC", "P-256":
                key = _p256(jwk)
            case _:
                return None
    except ValueError:
        return None
    return None if isinstance(kid, str) and kid != key.id else key


def _ed25519(jwk: dict[str, Any]) -> VerificationKey:
    x = _decode(jwk, "x")
    public = Ed25519PublicKey.from_public_bytes(x)
    return VerificationKey(
        _thumbprint(f'{{"crv":"Ed25519","kty":"OKP","x":"{jwk["x"]}"}}'),
        "ed25519",
        lambda data, signature: public.verify(signature, data),
    )


def _rsa(jwk: dict[str, Any]) -> VerificationKey:
    n, e = _decode(jwk, "n"), _decode(jwk, "e")
    if not 256 <= len(n) <= 1024 or n[0] == 0:
        raise ValueError("unsupported RSA key size")
    public = rsa.RSAPublicNumbers(int.from_bytes(e), int.from_bytes(n)).public_key()
    scheme = padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64)
    return VerificationKey(
        _thumbprint(f'{{"e":"{jwk["e"]}","kty":"RSA","n":"{jwk["n"]}"}}'),
        "rsa-pss-sha512",
        lambda data, signature: public.verify(signature, data, scheme, hashes.SHA512()),
    )


def _p256(jwk: dict[str, Any]) -> VerificationKey:
    x, y = _decode(jwk, "x"), _decode(jwk, "y")
    if len(x) != 32 or len(y) != 32:
        raise ValueError("wrong coordinate size")
    public = ec.EllipticCurvePublicNumbers(int.from_bytes(x), int.from_bytes(y), ec.SECP256R1()).public_key()

    def check(data: bytes, signature: bytes) -> None:
        if len(signature) != 64:
            raise InvalidSignature
        der = encode_dss_signature(int.from_bytes(signature[:32]), int.from_bytes(signature[32:]))
        public.verify(der, data, ec.ECDSA(hashes.SHA256()))

    return VerificationKey(
        _thumbprint(f'{{"crv":"P-256","kty":"EC","x":"{jwk["x"]}","y":"{jwk["y"]}"}}'),
        "ecdsa-p256-sha256",
        check,
    )


def _decode(jwk: dict[str, Any], name: str) -> bytes:
    text = jwk.get(name)
    if not isinstance(text, str):
        raise ValueError("missing key field")
    try:
        value = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except binascii.Error as error:
        raise ValueError("invalid base64url") from error
    # The key ID is a hash of this text, so only one spelling of a key may be accepted.
    if base64.urlsafe_b64encode(value).decode().rstrip("=") != text:
        raise ValueError("non-canonical key field")
    return value


def _thumbprint(text: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(text.encode()).digest()).decode().rstrip("=")
