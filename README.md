# SignedBots

Tells a website which bot sent a request, by checking the signature the bot put on it. There is a .NET version and a
Python version, and both must pass the same test cases.

It follows [draft-ietf-webbotauth-httpsig-protocol-01][draft] (Web Bot Auth), which builds on [RFC 9421][rfc]. The
draft can still change, so expect breaking changes here too.

## ASP.NET Core

```
dotnet add package SignedBots.AspNetCore
```

```csharp
builder.Services.AddSignedBots(o => o.TrustedAgents.Add("https://bot.example"));

var app = builder.Build();
app.UseSignedBots();

app.MapGet("/", (HttpContext c) => $"Hello, {c.GetSignedBot().Agent ?? "visitor"}");
app.MapGet("/feed", () => "...").RequireSignedBot();   // 403 unless a trusted bot signed the request
```

`RequireSignedBot` also works on `MapControllers()` and `MapRazorPages()`. Behind a proxy, call
`UseForwardedHeaders` before `UseSignedBots`, so that the scheme and host are the ones the bot signed.

## Python

```
pip install signedbots
```

```python
from signedbots import BotVerifier
from signedbots.asgi import SignedBotMiddleware   # FastAPI, Starlette, async Django
# from signedbots.wsgi import SignedBotMiddleware # Flask, Django

app = SignedBotMiddleware(app, BotVerifier(["https://bot.example"]))
```

The answer is in `scope["signed_bot"]` (ASGI) or `environ["signed_bot"]` (WSGI). The Python middleware never blocks a
request, so check `signed_bot.status` yourself.

## Answers

| Status | Meaning |
| --- | --- |
| not signed | The request has no bot signature. |
| verified | At least one signature is valid and comes from a trusted agent. |
| rejected | The request is signed, but no signature was accepted. Each one has a reason, such as `expired`. |
| undetermined | The bot's keys could not be fetched, so nothing was proved either way. |

## What it checks

- Every bot signature on the request, up to four, each on its own.
- Ed25519, RSA-PSS (2048 bits or more) and ECDSA P-256 keys.
- At most 32 covered parts in a signature, so an oversized one cannot tie up the server.
- The host and the bot's own address must be covered by the signature.
- Both forms of the `Signature-Agent` header are accepted, because some live bots still send the older one.
- Signatures must have an expiry, and last no longer than 24 hours unless you change the limit.
- Keys are fetched only from the addresses you trust, over HTTPS, without redirects. They are remembered for as long as
  the bot's server allows, from 5 seconds to 24 hours.

## What it does not do

- **Decide what a bot may do.** A valid signature says who sent the request, not whether to allow it.
- **Stop replays.** A captured request can be sent again until its signature expires.
- **Protect more than the bot signed.** Many bots sign only the host. Look at `Covered` (`covered` in Python) before you
  rely on the method, path or body. The body is never checked, even if `content-digest` is covered.
- **Find unsigned bots.** A request without a signature could come from anyone.
- **Read `@query-param`.** Signatures that cover it are refused.
- **Guess at a path.** Some WSGI servers, including Django's development server, only pass on a decoded path. Signatures
  that cover the path are refused there. Gunicorn and uWSGI pass on the raw path.
- **Rejoin repeated headers under WSGI.** Gunicorn and Flask's development server join repeated header lines without the
  space that the standard requires. A signature that covers such a header is refused.

## Tests

`vectors/published.json` holds the draft's Ed25519 examples (E.2.1 to E.2.3). `vectors/generated.json` holds 108 more
cases, written by `tools/make_vectors.py`, which signs requests without using either library.

```
cd dotnet && dotnet test
cd python && pip install -e .[test] && pytest
```

## Test site

`dotnet/samples/TestSite` is a small site that shows each visitor whether their request was signed, and why a signature
was refused. `render.yaml` deploys it to Render's free plan. Set `TRUSTED_AGENTS` to a comma-separated list of the bots
to trust.

[draft]: https://datatracker.ietf.org/doc/html/draft-ietf-webbotauth-httpsig-protocol-01
[rfc]: https://www.rfc-editor.org/rfc/rfc9421
