"""Rebuilds the exact text that the signer signed (RFC 9421, section 2.5)."""

from __future__ import annotations

from collections.abc import Callable

from . import _reasons as reasons
from ._fields import FieldError, InnerList, parse_dictionary, serialize


# Each component can mean reading a whole header again, so a request must not be able to ask for thousands.
_MAX_COMPONENTS = 32


class CannotBuild(Exception):
    """The signed text cannot be rebuilt. The reason is the first argument."""

    @property
    def reason(self) -> str:
        return str(self.args[0])


Resolver = Callable[[str, str | None], str]


def build(signature_input: InnerList, resolve: Resolver) -> bytes:
    if len(signature_input.items) > _MAX_COMPONENTS:
        raise CannotBuild(reasons.TOO_MANY_COMPONENTS)
    lines: list[str] = []
    seen: set[str] = set()
    for component in signature_input.items:
        name = component.value
        if not isinstance(name, str) or not name:
            raise CannotBuild(reasons.MALFORMED)
        identifier = serialize(component)
        if identifier in seen or name == "@signature-params" or name != name.lower():
            raise CannotBuild(reasons.MALFORMED)
        seen.add(identifier)

        qualifier = None
        if component.params:
            match list(component.params.items()):
                case [("key", str(member))]:
                    qualifier = "key:" + member
                case [("req", True)]:
                    qualifier = "req"
                case _:
                    raise CannotBuild(reasons.UNSUPPORTED_COMPONENT)

        text = resolve(name, qualifier)
        if "\r" in text or "\n" in text:
            raise CannotBuild(reasons.MALFORMED)
        lines.append(f"{identifier}: {text}")
    lines.append(f'"@signature-params": {serialize(signature_input)}')
    return "\n".join(lines).encode("latin-1", "replace")


def field_value(header: str | None, qualifier: str | None) -> str:
    """The value of an ordinary header, or of one member of it."""
    if qualifier == "req":
        raise CannotBuild(reasons.UNSUPPORTED_COMPONENT)
    if header is None:
        raise CannotBuild(reasons.MISSING_COMPONENT)
    if qualifier is None:
        return header
    try:
        member = parse_dictionary(header).get(qualifier.removeprefix("key:"))
    except FieldError as error:
        raise CannotBuild(reasons.UNSUPPORTED_COMPONENT) from error
    if member is None:
        raise CannotBuild(reasons.MISSING_COMPONENT)
    return serialize(member)


def normalize_authority(authority: str, scheme: str) -> str:
    return authority.lower().removesuffix(":443" if scheme == "https" else ":80")
