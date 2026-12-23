"""Writes vectors/generated.json.

This file signs requests by hand and does not import the library, so a mistake in the library cannot
hide itself. The keys exist only for these tests. Each run makes new RSA and P-256 keys.
"""

import base64
import hashlib
import json
import pathlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

NOW = 1_800_000_000
AGENT = "https://bot.example"
WELL_KNOWN = "/.well-known/http-message-signatures-directory"
MEDIA_TYPE = "application/http-message-signatures-directory+json"
TAG = ';tag="web-bot-auth"'


def b64(data):
    return base64.b64encode(data).decode()


def b64url(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


class Key:
    def __init__(self, fields, sign):
        self.jwk = fields
        text = json.dumps(dict(sorted(fields.items())), separators=(",", ":"))
        self.id = b64url(hashlib.sha256(text.encode()).digest())
        self.sign = sign


def ed25519(seed):
    private = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    x = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return Key({"kty": "OKP", "crv": "Ed25519", "x": b64url(x)}, private.sign)


def rsa_pss():
    private = rsa.generate_private_key(65537, 2048)
    numbers = private.public_key().public_numbers()
    scheme = padding.PSS(padding.MGF1(hashes.SHA512()), 64)
    fields = {"kty": "RSA", "n": b64url(numbers.n.to_bytes(256)), "e": b64url(numbers.e.to_bytes(3))}
    return Key(fields, lambda data: private.sign(data, scheme, hashes.SHA512()))


def p256():
    private = ec.generate_private_key(ec.SECP256R1())
    numbers = private.public_key().public_numbers()
    fields = {"kty": "EC", "crv": "P-256", "x": b64url(numbers.x.to_bytes(32)), "y": b64url(numbers.y.to_bytes(32))}

    def sign(data):
        r, s = decode_dss_signature(private.sign(data, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32) + s.to_bytes(32)

    return Key(fields, sign)


ED, OTHER, RSA, P256 = ed25519(1), ed25519(2), rsa_pss(), p256()

HOST = ('"@authority"', "shop.example")
SIG_AGENT = ('"signature-agent";key="sig1"', f'"{AGENT}"')
PATH = ('"@path"', "/items")


def params(key=ED, created=NOW - 10, expires=NOW + 300, extra="", tag=TAG):
    return f';created={created};expires={expires};keyid="{key.id}"{extra}{tag}'


def signature(components=(HOST, SIG_AGENT), key=ED, label="sig1", parameters=None):
    """Returns the Signature-Input and Signature members for one signature."""
    signed = "(" + " ".join(name for name, _ in components) + ")" + (params(key) if parameters is None else parameters)
    text = "".join(f"{name}: {value}\n" for name, value in components) + f'"@signature-params": {signed}'
    return f"{label}={signed}", f"{label}=:{b64(key.sign(text.encode()))}:"


def headers(*signatures, agent=f'sig1="{AGENT}"', more=()):
    result = [["Signature-Input", ", ".join(s[0] for s in signatures)], ["Signature", ", ".join(s[1] for s in signatures)]]
    return result + ([["Signature-Agent", agent]] if agent else []) + [list(h) for h in more]


def directory(*keys, status=200, media_type=MEDIA_TYPE, body=None, more=None):
    body = json.dumps({"keys": [key.jwk for key in keys]}) if body is None else body
    return {"status": status, "headers": {"content-type": media_type, **(more or {})}, "body": body}


def signed_directory(key, body_key=None, authority="bot.example"):
    result = directory(body_key or key)
    digest = f"sha-256=:{b64(hashlib.sha256(result['body'].encode()).digest())}:"
    signed = signature(
        (('"@authority";req', authority), ('"content-digest"', digest)),
        key,
        parameters=params(key, tag=';tag="http-message-signatures-directory"'),
    )
    result["headers"] |= {"content-digest": digest, "signature-input": signed[0], "signature": signed[1]}
    return result


cases = []


def case(name, request_headers, status, reasons, target="/items?id=7", method="GET", authority="shop.example",
         directories=None, options=None, scheme="https"):
    cases.append({
        "name": name,
        "now": NOW,
        "options": {"trustedAgents": [AGENT], **(options or {})},
        "request": {"method": method, "scheme": scheme, "authority": authority, "target": target, "headers": request_headers},
        "directories": {AGENT + WELL_KNOWN: directory(ED, RSA, P256)} if directories is None else directories,
        "expected": {"status": status, "reasons": reasons},
    })


def ok(name, request_headers, **kwargs):
    case(name, request_headers, "verified", [None], **kwargs)


def bad(name, reason, request_headers, **kwargs):
    case(name, request_headers, "rejected", [reason], **kwargs)


plain = signature()
every = (
    ('"@method"', "GET"), HOST, ('"@scheme"', "https"), ('"@target-uri"', "https://shop.example/items?id=7"),
    PATH, ('"@query"', "?id=7"), ('"@request-target"', "/items?id=7"), SIG_AGENT,
)

# Accepted requests.
ok("ed25519", headers(plain))
ok("rsa pss", headers(signature(key=RSA)))
ok("ecdsa p-256", headers(signature(key=P256)))
ok("matching alg", headers(signature(parameters=params(extra=';alg="ed25519"'))))
ok("every request component", headers(signature(every)))
ok("target uri without authority", headers(signature((every[3], SIG_AGENT))))
ok("default port and upper case host", headers(plain), authority="Shop.Example:443")
ok("custom port", headers(signature((('"@authority"', "shop.example:8443"), SIG_AGENT))), authority="shop.example:8443")
ok("escaped path is kept as sent", headers(signature((HOST, ('"@path"', "/a%2Fb/../c"), SIG_AGENT))), target="/a%2Fb/../c")
ok("empty query", headers(signature((HOST, ('"@query"', "?"), SIG_AGENT))), target="/items")
ok("repeated header lines", headers(signature((HOST, ('"x-note"', "one, two"), SIG_AGENT)), more=[("X-Note", " one "), ("x-note", "two")]))
ok("spaces inside the header", headers((plain[0].replace(";", "; ").replace("; key", ";key"), plain[1])))
ok("skewed clock within limit", headers(signature(parameters=params(created=NOW + 20))))
ok("agent with trailing slash", headers(signature((HOST, ('"signature-agent";key="sig1"', f'"{AGENT}/"'))), agent=f'sig1="{AGENT}/"'))
ok("agent address with a path", headers(signature((HOST, ('"signature-agent";key="sig1"', f'"{AGENT}/keys"'))), agent=f'sig1="{AGENT}/keys"'),
   options={"trustedAgents": [AGENT + "/keys"]}, directories={AGENT + "/keys": directory(ED, media_type="application/json")})
ok("unusable keys are skipped", headers(plain), directories={AGENT + WELL_KNOWN: directory(
    body=json.dumps({"keys": [1, {"kty": "OKP", "crv": "Ed25519", "x": "AA"}, {"kty": "RSA", "n": "AQAB", "e": "AQAB"}, {"kty": "oct", "k": "AA"}, ED.jwk]}))})

legacy = signature((HOST, ('"signature-agent"', f'"{AGENT}"')))
ok("legacy agent header", headers(legacy, agent=f'"{AGENT}"'))
bad("legacy agent header when refused", "agent_invalid", headers(legacy, agent=f'"{AGENT}"'), options={"allowLegacyAgentHeader": False})
bad("legacy agent header not covered", "agent_not_covered", headers(signature((HOST,)), agent=f'"{AGENT}"'))
bad("changed legacy agent header", "agent_not_trusted", headers(legacy, agent='"https://evil.example"'))

# Requests that are not signed by a bot.
case("no signature", [], "not_signed", [])
case("signature for another purpose", headers(signature(parameters=params(tag=';tag="payments"'))), "not_signed", [])
case("signature without a tag", headers(signature(parameters=params(tag=""))), "not_signed", [])

# Tampering.
bad("changed host", "bad_signature", headers(plain), authority="evil.example")
bad("changed method", "bad_signature", headers(signature(every)), method="POST")
bad("changed path", "bad_signature", headers(signature((HOST, PATH, SIG_AGENT))), target="/admin")
bad("changed scheme", "bad_signature", headers(signature(every)), scheme="http")
bad("changed query", "bad_signature", headers(signature(every)), target="/items?id=8")
bad("decoded path", "bad_signature", headers(signature((HOST, ('"@path"', "/a%2Fb"), SIG_AGENT))), target="/a/b")
bad("extended expiry", "bad_signature", headers((plain[0].replace(str(NOW + 300), str(NOW + 900)), plain[1])))
bad("reordered parameters", "bad_signature", headers((plain[0].replace(TAG, "").replace(")", ")" + TAG), plain[1])))
bad("changed covered header", "bad_signature", headers(signature((HOST, ('"x-note"', "one"), SIG_AGENT)), more=[("X-Note", "two")]))
bad("signed by another key", "bad_signature", headers(signature(key=OTHER, parameters=params(ED))))
bad("short signature", "bad_signature", headers((plain[0], "sig1=:AAAA:")))
bad("empty signature", "bad_signature", headers((plain[0], "sig1=::")))
for name, key in (("rsa", RSA), ("p-256", P256)):
    bad(f"short {name} signature", "bad_signature", headers((signature(key=key)[0], "sig1=:AAAA:")))

# Rules about time and parameters.
bad("expired", "expired", headers(signature(parameters=params(created=NOW - 400, expires=NOW - 1))))
bad("expires now", "expired", headers(signature(parameters=params(expires=NOW))))
bad("created in the future", "not_yet_valid", headers(signature(parameters=params(created=NOW + 31))))
bad("lifetime over a day", "lifetime_too_long", headers(signature(parameters=params(expires=NOW + 86400))))
bad("no expiry", "missing_parameter", headers(signature(parameters=f';created={NOW};keyid="{ED.id}"' + TAG)))
bad("no created time", "missing_parameter", headers(signature(parameters=f';expires={NOW + 9};keyid="{ED.id}"' + TAG)))
bad("no key id", "missing_parameter", headers(signature(parameters=f";created={NOW};expires={NOW + 9}" + TAG)))
bad("created is text", "missing_parameter", headers(signature(parameters=f';created="{NOW}";expires={NOW + 9};keyid="{ED.id}"' + TAG)))
bad("created is a flag", "missing_parameter", headers(signature(parameters=f';created;expires={NOW + 9};keyid="{ED.id}"' + TAG)))
bad("wrong alg", "algorithm_mismatch", headers(signature(parameters=params(extra=';alg="rsa-pss-sha512"'))))
bad("shared secret alg", "algorithm_mismatch", headers(signature(parameters=params(extra=';alg="hmac-sha256"'))))
bad("alg is not text", "algorithm_mismatch", headers(signature(parameters=params(extra=";alg=ed25519"))))

# Rules about what is covered.
bad("host not covered", "host_not_covered", headers(signature((PATH, SIG_AGENT))))
bad("nothing covered", "host_not_covered", headers(signature(())))
bad("agent not covered", "agent_not_covered", headers(signature((HOST,))))
bad("agent header missing", "agent_invalid", headers(plain, agent=None))
bad("agent under another label", "agent_invalid", headers(plain, agent=f'sig2="{AGENT}"'))
for name, address in (
    ("http agent", "http://bot.example"), ("agent with a query", AGENT + "?a=1"), ("agent with a user", "https://a@bot.example"),
    ("agent with dot segments", AGENT + "/../x"), ("agent in upper case", "https://BOT.example"), ("data agent", "data:,x"),
):
    bad(name, "agent_invalid", headers(signature((HOST, ('"signature-agent";key="sig1"', f'"{address}"'))), agent=f'sig1="{address}"'))
bad("agent with parameters", "agent_invalid", headers(signature((HOST, ('"signature-agent";key="sig1"', f'"{AGENT}";a=1'))), agent=f'sig1="{AGENT}";a=1'))
for name, address in (("unknown agent", "https://other.example"), ("similar agent", "https://bot.example.evil.example"), ("agent on another port", AGENT + ":8443")):
    bad(name, "agent_not_trusted", headers(signature((HOST, ('"signature-agent";key="sig1"', f'"{address}"'))), agent=f'sig1="{address}"'))
bad("raw path unavailable", "missing_component", headers(signature((HOST, PATH, SIG_AGENT))), target=None)
ok("raw path unavailable but not covered", headers(plain), target=None)
bad("covered header missing", "missing_component", headers(signature((HOST, ('"x-note"', "one"), SIG_AGENT))))
bad("unknown component", "unsupported_component", headers(signature((HOST, ('"@status"', "200"), SIG_AGENT))))
notes = [(f"x-{i}", "one") for i in range(31)]
covered_notes = [(f'"{name}"', value) for name, value in notes]
ok("most components allowed", headers(signature((HOST, SIG_AGENT, *covered_notes[:30])), more=notes[:30]))
bad("too many components", "too_many_components", headers(signature((HOST, SIG_AGENT, *covered_notes)), more=notes))
bad("query param component", "unsupported_component", headers(signature((HOST, ('"@query-param";name="id"', "7"), SIG_AGENT))))
bad("unknown component flag", "unsupported_component", headers(signature((HOST, ('"x-note";sf', "one"), SIG_AGENT)), more=[("X-Note", "one")]))
bad("response only flag", "unsupported_component", headers(signature((HOST, ('"@authority";req', "shop.example"), SIG_AGENT))))
bad("repeated component", "malformed", headers(signature((HOST, HOST, SIG_AGENT))))
bad("upper case component", "malformed", headers(signature((HOST, ('"X-Note"', "one"), SIG_AGENT)), more=[("X-Note", "one")]))
bad("signature params covered", "malformed", headers(signature((HOST, SIG_AGENT, ('"@signature-params"', "x")))))

# Headers that cannot be read in exactly one way.
bad("unreadable input", "malformed", headers(("sig1=(", plain[1])))
bad("repeated label", "malformed", headers(plain, plain))
bad("no matching signature", "malformed", headers((plain[0], plain[1].replace("sig1", "sig2"))))
bad("signature header missing", "malformed", [["Signature-Input", plain[0]], ["Signature-Agent", f'sig1="{AGENT}"']])
bad("signature is text", "malformed", headers((plain[0], 'sig1="AAAA"')))
bad("base64 with a space", "malformed", headers((plain[0], plain[1].replace("=:", "=: ", 1))))
bad("base64 without padding", "malformed", headers((plain[0], "sig1=:AAAAA:")))
bad("base64 with spare bits", "malformed", headers((plain[0], "sig1=:AB==:")))
bad("trailing comma", "malformed", headers((plain[0] + ",", plain[1])))
bad("decimal time", "malformed", headers((plain[0].replace(f"created={NOW - 10}", f"created={NOW - 10}.5"), plain[1])))
bad("integer too long", "malformed", headers((plain[0].replace(f"created={NOW - 10}", "created=1234567890123456"), plain[1])))
bad("repeated parameter", "malformed", headers((plain[0] + ";created=1", plain[1])))

# Several signatures.
second = signature((HOST, ('"signature-agent";key="sig2"', f'"{AGENT}"')), key=RSA, label="sig2")
both_agents = f'sig1="{AGENT}", sig2="{AGENT}"'
case("two valid signatures", headers(plain, second, agent=both_agents), "verified", [None, None])
case("bad then good", headers((plain[0], "sig1=:AAAA:"), second, agent=both_agents), "verified", ["bad_signature", None])
case("other purpose then good", headers(signature(label="pay", parameters=params(tag=';tag="payments"')), plain), "verified", [None])
case("agent borrowed from another label", headers(signature((HOST, ('"signature-agent";key="sig2"', f'"{AGENT}"'))), agent=both_agents), "rejected", ["agent_not_covered"])
case("too many signatures", headers(*(signature(label=f"s{i}") for i in range(5))), "rejected", ["too_many_signatures"])

# Key lists.
case("list unreachable", headers(plain), "undetermined", ["directory_unavailable"], directories={})
for name, response in (
    ("list is a redirect", directory(ED, status=302, more={"location": "https://bot.example/x"})),
    ("list not found", directory(ED, status=404)),
    ("list has the wrong media type", directory(ED, media_type="application/json")),
    ("list is not json", directory(body="<html>")),
    ("list has no keys field", directory(body="{}")),
    ("list is an array", directory(body="[]")),
):
    case(name, headers(plain), "undetermined", ["directory_unavailable"], directories={AGENT + WELL_KNOWN: response})
bad("key not listed", "key_not_found", headers(plain), directories={AGENT + WELL_KNOWN: directory(OTHER)})
bad("key listed for encryption", "key_not_found", headers(plain), directories={AGENT + WELL_KNOWN: directory(body=json.dumps({"keys": [{**ED.jwk, "use": "enc"}]}))})
bad("key listed under a false id", "key_not_found", headers(plain), directories={AGENT + WELL_KNOWN: directory(body=json.dumps({"keys": [{**ED.jwk, "kid": OTHER.id}]}))})
broken = '{"keys": [{"kty": "\\ud800"}, ' + json.dumps(ED.jwk) + "]}"
ok("list with one broken key", headers(plain), directories={AGENT + WELL_KNOWN: directory(body=broken)})
strict = {"requireSignedDirectory": True}
ok("signed list", headers(plain), options=strict, directories={AGENT + WELL_KNOWN: signed_directory(ED)})
bad("unsigned list when a signed one is required", "key_not_found", headers(plain), options=strict)
bad("list signed for another host", "key_not_found", headers(plain), options=strict, directories={AGENT + WELL_KNOWN: signed_directory(ED, authority="evil.example")})
changed = signed_directory(ED)
changed["body"] += " "
bad("signed list with a changed body", "key_not_found", headers(plain), options=strict, directories={AGENT + WELL_KNOWN: changed})

names = [c["name"] for c in cases]
assert len(names) == len(set(names))
path = pathlib.Path(__file__).parent.parent / "vectors" / "generated.json"
path.write_text(json.dumps(cases, indent=1) + "\n")
print(len(cases), "cases")
