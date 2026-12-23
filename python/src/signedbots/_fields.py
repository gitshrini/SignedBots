"""The subset of RFC 8941 that request signatures use.

It is stricter than the RFC in two places: repeated keys and decimals are refused, so there is only
one way to read a header.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass


class FieldError(ValueError):
    """The header is not a valid structured field."""


@dataclass(frozen=True)
class Token:
    """An unquoted token, kept apart from quoted strings."""

    value: str


Bare = bool | int | str | bytes | Token
Parameters = dict[str, Bare]


@dataclass(frozen=True)
class Item:
    value: Bare
    params: Parameters


@dataclass(frozen=True)
class InnerList:
    items: list[Item]
    params: Parameters


Member = Item | InnerList

_KEY = re.compile(r"[a-z*][a-z0-9_.*-]*")
_INTEGER = re.compile(r"-?[0-9]{1,15}(?![0-9.])")
_TOKEN = re.compile(r"[A-Za-z*][A-Za-z0-9!#$%&'*+.^_`|~:/-]*")
_STRING = re.compile(r'"((?:[ !#-\[\]-~]|\\["\\])*)"')
_BYTES = re.compile(r":([A-Za-z0-9+/]*={0,2}):")


class _Parser:
    def __init__(self, text: str) -> None:
        self.text = text.strip(" ")
        self.pos = 0

    @property
    def at_end(self) -> bool:
        return self.pos >= len(self.text)

    def peek(self) -> str:
        return self.text[self.pos : self.pos + 1]

    def take(self, char: str) -> bool:
        if self.peek() != char:
            return False
        self.pos += 1
        return True

    def skip(self, chars: str) -> None:
        while not self.at_end and self.peek() in chars:
            self.pos += 1

    def match(self, pattern: re.Pattern[str]) -> re.Match[str]:
        found = pattern.match(self.text, self.pos)
        if found is None:
            raise FieldError(f"unexpected text at position {self.pos}")
        self.pos = found.end()
        return found

    def bare(self) -> Bare:
        char = self.peek()
        if char == '"':
            return re.sub(r"\\(.)", r"\1", self.match(_STRING)[1])
        if char == ":":
            text = self.match(_BYTES)[1]
            try:
                value = base64.b64decode(text, validate=True)
            except binascii.Error as error:
                raise FieldError("invalid base64") from error
            if base64.b64encode(value).decode() != text:
                raise FieldError("non-canonical base64")
            return value
        if char == "?":
            self.pos += 1
            if self.take("1"):
                return True
            if self.take("0"):
                return False
            raise FieldError("invalid boolean")
        if char == "-" or "0" <= char <= "9":
            return int(self.match(_INTEGER)[0])
        return Token(self.match(_TOKEN)[0])

    def parameters(self) -> Parameters:
        result: Parameters = {}
        while self.take(";"):
            self.skip(" ")
            key = self.match(_KEY)[0]
            if key in result:
                raise FieldError("repeated parameter")
            result[key] = self.bare() if self.take("=") else True
        return result

    def item(self) -> Item:
        value = self.bare()
        return Item(value, self.parameters())

    def inner_list(self) -> InnerList:
        self.pos += 1
        items: list[Item] = []
        while True:
            self.skip(" ")
            if self.take(")"):
                return InnerList(items, self.parameters())
            items.append(self.item())
            if self.peek() not in (" ", ")"):
                raise FieldError("invalid inner list")

    def dictionary(self) -> dict[str, Member]:
        result: dict[str, Member] = {}
        while not self.at_end:
            key = self.match(_KEY)[0]
            member: Member
            if self.take("="):
                member = self.inner_list() if self.peek() == "(" else self.item()
            else:
                member = Item(True, self.parameters())
            if key in result:
                raise FieldError("repeated dictionary key")
            result[key] = member
            self.skip(" \t")
            if self.at_end:
                break
            if not self.take(","):
                raise FieldError("expected a comma")
            self.skip(" \t")
            if self.at_end:
                raise FieldError("trailing comma")
        return result


def parse_dictionary(text: str) -> dict[str, Member]:
    return _Parser(text).dictionary()


def parse_item(text: str) -> Item:
    parser = _Parser(text)
    item = parser.item()
    if not parser.at_end:
        raise FieldError("unexpected text after item")
    return item


def _bare(value: Bare) -> str:
    if isinstance(value, bool):
        return "?1" if value else "?0"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, bytes):
        return f":{base64.b64encode(value).decode()}:"
    if isinstance(value, Token):
        return value.value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _parameters(params: Parameters) -> str:
    return "".join(f";{key}" if value is True else f";{key}={_bare(value)}" for key, value in params.items())


def serialize(member: Member) -> str:
    if isinstance(member, InnerList):
        return "(" + " ".join(map(serialize, member.items)) + ")" + _parameters(member.params)
    return _bare(member.value) + _parameters(member.params)
