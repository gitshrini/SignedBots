# signedbots

Tells a website which bot sent a request, by checking the signature the bot put on it. It follows
[Web Bot Auth](https://datatracker.ietf.org/doc/html/draft-ietf-webbotauth-httpsig-protocol-01), which is still a draft,
so expect breaking changes.

```
pip install signedbots
```

```python
from signedbots import BotVerifier
from signedbots.asgi import SignedBotMiddleware   # FastAPI, Starlette, async Django
# from signedbots.wsgi import SignedBotMiddleware # Flask, Django

app = SignedBotMiddleware(app, BotVerifier(["https://bot.example"]))
```

The answer is in `scope["signed_bot"]` (ASGI) or `environ["signed_bot"]` (WSGI). The middleware never blocks a request,
so check `signed_bot.status` yourself. A valid signature says who sent a request, not whether to allow it.

Read [what it checks and what it does not do](https://github.com/gitshrini/SignedBots#what-it-checks) before you rely on
it. There is a .NET version in the same repository.
