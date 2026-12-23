from __future__ import annotations

import re
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import Enum

from . import _reasons as reasons
from ._base import CannotBuild, build, field_value, normalize_authority
from ._directory import Fetcher, KeyDirectory, fetch_directory
from ._fields import FieldError, InnerList, Item, Member, parse_dictionary, parse_item, serialize

TAG = "web-bot-auth"

_AGENT = re.compile(r"https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?")


class BotStatus(Enum):
    """The overall answer for a request."""

    NOT_SIGNED = "not_signed"
    """The request carries no bot signature."""
    VERIFIED = "verified"
    """At least one signature is valid and comes from a trusted agent."""
    REJECTED = "rejected"
    """The request is signed, but no signature could be accepted."""
    UNDETERMINED = "undetermined"
    """No signature was accepted, and at least one could not be checked because its keys were unavailable."""


@dataclass(frozen=True)
class SignatureResult:
    """The answer for one signature on a request. Trust `agent` only when `is_valid` is true."""

    label: str
    reason: str | None
    agent: str | None = None
    key_id: str | None = None
    covered: tuple[str, ...] = ()

    @property
    def is_valid(self) -> bool:
        return self.reason is None


@dataclass(frozen=True)
class BotResult:
    """The answer for a request, with one entry for each bot signature it carries."""

    status: BotStatus
    signatures: tuple[SignatureResult, ...] = ()

    @property
    def agent(self) -> str | None:
        """The verified agent's address, or None."""
        return next((s.agent for s in self.signatures if s.is_valid), None)


class SignedRequest:
    """The parts of an HTTP request that a signature can cover, as they were sent on the wire.

    `target` is the raw path and query, exactly as received. A decoded or cleaned path gives a different
    signature. Pass None if the raw value is not available, and signatures that cover the path are refused.
    """

    def __init__(
        self, method: str, scheme: str, authority: str, target: str | None, headers: Iterable[tuple[str, str]]
    ) -> None:
        self.method = method
        self.scheme = scheme.lower()
        self.authority = normalize_authority(authority, self.scheme)
        self.target = target if target and target.startswith("/") else None
        self._headers: dict[str, str] = {}
        for name, value in headers:
            key, trimmed = name.lower(), value.strip(" \t")
            self._headers[key] = f"{self._headers[key]}, {trimmed}" if key in self._headers else trimmed

    def header(self, name: str) -> str | None:
        return self._headers.get(name)

    def _component(self, name: str, qualifier: str | None) -> str:
        if not name.startswith("@"):
            return field_value(self.header(name), qualifier)
        if qualifier is not None:
            raise CannotBuild(reasons.UNSUPPORTED_COMPONENT)
        match name:
            case "@method":
                return self.method
            case "@scheme":
                return self.scheme
            case "@authority":
                return self._present(self.authority)
            case "@request-target":
                return self._present(self.target)
            case "@target-uri":
                return f"{self.scheme}://{self.authority}{self._present(self.target)}"
            case "@path":
                return self._present(self.target).partition("?")[0]
            case "@query":
                return "?" + self._present(self.target).partition("?")[2]
            case _:
                raise CannotBuild(reasons.UNSUPPORTED_COMPONENT)

    @staticmethod
    def _present(value: str | None) -> str:
        if not value:
            raise CannotBuild(reasons.MISSING_COMPONENT)
        return value


class BotVerifier:
    """Checks which bot sent a request, using the signature that the bot put on it.

    A valid signature proves who sent the request. It does not mean the request should be allowed, and it
    does not stop the same request being sent again before the signature expires.

    Keep one verifier for the life of the app, because it remembers each agent's keys. Keys are only ever
    fetched from the addresses in `trusted_agents`, so a caller cannot make the server contact another host.

    The older single-string `Signature-Agent` header is accepted by default, because some live bots still send
    it. The signature must cover the header either way.
    """

    def __init__(
        self,
        trusted_agents: Iterable[str],
        *,
        max_lifetime: int = 24 * 60 * 60,
        clock_skew: int = 30,
        allow_legacy_agent_header: bool = True,
        require_signed_directory: bool = False,
        max_signatures: int = 4,
        fetch: Fetcher = fetch_directory,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if isinstance(trusted_agents, str):
            raise TypeError("trusted_agents must be a list of addresses, not one string")
        trusted: set[str] = set()
        for address in trusted_agents:
            agent = _parse_agent(address)
            if agent is None:
                raise ValueError(f"{address!r} is not a plain https address")
            trusted.add(agent)
        self._trusted = trusted
        self._max_lifetime = max_lifetime
        self._clock_skew = clock_skew
        self._allow_legacy = allow_legacy_agent_header
        self._max_signatures = max_signatures
        self._clock = clock
        self._directory = KeyDirectory(trusted, fetch, clock, require_signed_directory)

    def verify(self, request: SignedRequest) -> BotResult:
        """Checks every bot signature on a request. It may fetch keys, so call it from a worker thread in async code."""
        input_header = request.header("signature-input")
        if input_header is None:
            return BotResult(BotStatus.NOT_SIGNED)
        try:
            inputs = parse_dictionary(input_header)
            signatures = parse_dictionary(request.header("signature") or "")
        except FieldError:
            return BotResult(BotStatus.REJECTED, (SignatureResult("", reasons.MALFORMED),))

        # Signatures made for another purpose are not this library's business.
        ours = {label: member for label, member in inputs.items() if member.params.get("tag") == TAG}
        if len(ours) > self._max_signatures:
            return BotResult(BotStatus.REJECTED, (SignatureResult("", reasons.TOO_MANY_SIGNATURES),))

        results = tuple(self._check(request, label, member, signatures.get(label)) for label, member in ours.items())
        if not results:
            status = BotStatus.NOT_SIGNED
        elif any(r.is_valid for r in results):
            status = BotStatus.VERIFIED
        elif any(r.reason == reasons.DIRECTORY_UNAVAILABLE for r in results):
            status = BotStatus.UNDETERMINED
        else:
            status = BotStatus.REJECTED
        return BotResult(status, results)

    def _check(
        self, request: SignedRequest, label: str, signature_input: Member, signature: Member | None
    ) -> SignatureResult:
        params = signature_input.params
        named_key = params.get("keyid")
        key_id = named_key if isinstance(named_key, str) else None
        covered = tuple(map(serialize, signature_input.items)) if isinstance(signature_input, InnerList) else ()
        agent: str | None = None

        def result(reason: str | None) -> SignatureResult:
            return SignatureResult(label, reason, agent, key_id, covered)

        if (
            not isinstance(signature_input, InnerList)
            or not isinstance(signature, Item)
            or not isinstance(signature.value, bytes)
        ):
            return result(reasons.MALFORMED)

        created, expires = params.get("created"), params.get("expires")
        if type(created) is not int or type(expires) is not int or key_id is None:
            return result(reasons.MISSING_PARAMETER)
        now = int(self._clock())
        if created > now + self._clock_skew:
            return result(reasons.NOT_YET_VALID)
        if expires <= now:
            return result(reasons.EXPIRED)
        if expires - created > self._max_lifetime:
            return result(reasons.LIFETIME_TOO_LONG)
        if '"@authority"' not in covered and '"@target-uri"' not in covered:
            return result(reasons.HOST_NOT_COVERED)

        agent, component = self._read_agent(request, label)
        if agent is None:
            return result(reasons.AGENT_INVALID)
        if component not in covered:
            return result(reasons.AGENT_NOT_COVERED)
        if agent not in self._trusted:
            return result(reasons.AGENT_NOT_TRUSTED)

        # Keys are looked up last, so a request that fails a cheap check never causes a fetch.
        try:
            data = build(signature_input, request._component)
            key = self._directory.find(agent, key_id)
        except CannotBuild as error:
            return result(error.reason)
        if params.get("alg", key.algorithm) != key.algorithm:
            return result(reasons.ALGORITHM_MISMATCH)
        return result(None if key.verify(data, signature.value) else reasons.BAD_SIGNATURE)

    def _read_agent(self, request: SignedRequest, label: str) -> tuple[str | None, str]:
        header = request.header("signature-agent")
        member: Member | None = None
        component = f'"signature-agent";key="{label}"'
        try:
            if header is not None and header.startswith('"'):
                component = '"signature-agent"'
                member = parse_item(header) if self._allow_legacy else None
            elif header is not None:
                member = parse_dictionary(header).get(label)
        except FieldError:
            return None, component
        if not isinstance(member, Item) or member.params or not isinstance(member.value, str):
            return None, component
        return _parse_agent(member.value), component


def _parse_agent(text: str) -> str | None:
    """Returns the address in the one form used for comparison, or None if it is not a plain https address."""
    if _AGENT.fullmatch(text) is None or "/." in text:
        return None
    return text[:-1] if text.find("/", len("https://")) == len(text) - 1 else text
