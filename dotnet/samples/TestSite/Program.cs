using System.Net;
using System.Text;
using SignedBots;
using SignedBots.AspNetCore;

var builder = WebApplication.CreateSlimBuilder(args);

// A comma-separated list, such as "https://bot.example,https://other.example".
var trusted = (builder.Configuration["TRUSTED_AGENTS"] ?? "")
    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

builder.WebHost.ConfigureKestrel(o =>
{
    o.AddServerHeader = false;
    o.Limits.MaxRequestBodySize = 0;
});
builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);
builder.Services.AddSignedBots(o =>
{
    foreach (var agent in trusted)
    {
        o.TrustedAgents.Add(agent);
    }
});

var app = builder.Build();

// The host ends TLS in front of this app, and visitors can only reach it over HTTPS.
if (!app.Environment.IsDevelopment())
{
    app.Use((context, next) =>
    {
        context.Request.Scheme = "https";
        return next(context);
    });
}

app.Use((context, next) =>
{
    var headers = context.Response.Headers;
    headers.CacheControl = "no-store";
    headers.ContentSecurityPolicy = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'";
    headers.XContentTypeOptions = "nosniff";
    headers["Referrer-Policy"] = "no-referrer";
    headers["X-Robots-Tag"] = "noindex";
    return next(context);
});

app.MapGet("/healthz", () => "ok");
app.UseWhen(c => c.Request.Path != "/healthz", branch => branch.UseSignedBots());

app.MapGet("/", (HttpContext context) =>
{
    var bot = context.GetSignedBot();
    foreach (var signature in bot.Signatures)
    {
        Log.Checked(app.Logger, bot.Status, signature.Reason ?? "valid", signature.Agent, signature.Covered);
    }

    return Results.Content(Page.Render(bot, context.Request), "text/html; charset=utf-8");
});

app.MapGet("/bots-only", () => "Your signature is valid.").RequireSignedBot();

app.Run();

internal static partial class Log
{
    // Only signed requests are logged, without the visitor's IP address or any other header.
    [LoggerMessage(Level = LogLevel.Information, Message = "{Status} {Reason} agent={Agent} covered={Covered}")]
    public static partial void Checked(ILogger logger, BotStatus status, string reason, string? agent, IReadOnlyList<string> covered);
}

internal static class Page
{
    private static readonly string[] Shown = ["Signature-Agent", "Signature-Input", "Signature"];

    public static string Render(BotResult bot, HttpRequest request)
    {
        var (title, text) = bot.Status switch
        {
            BotStatus.Verified => ("Verified", $"This request was signed by {bot.Agent}."),
            BotStatus.Rejected => ("Rejected", "This request is signed, but the signature was not accepted."),
            BotStatus.Undetermined => ("Undetermined", "This request is signed, but the bot's keys could not be fetched."),
            _ => ("Not signed", "This request has no bot signature. That is normal for a person using a browser."),
        };

        var html = new StringBuilder();
        html.Append("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>").Append(title)
            .Append("</title><meta name=\"viewport\" content=\"width=device-width\"><style>")
            .Append("body{font:16px/1.5 system-ui,sans-serif;max-width:44rem;margin:3rem auto;padding:0 1rem;color:#222}")
            .Append("dt{font-weight:600;margin-top:.75rem}dd{margin:0;overflow-wrap:anywhere}footer{margin-top:3rem;color:#666}")
            .Append("</style></head><body><h1>").Append(title).Append("</h1><p>").Append(Encode(text)).Append("</p><dl>");

        foreach (var signature in bot.Signatures)
        {
            Row(html, "Signature " + signature.Label, signature.Reason ?? "valid");
            Row(html, "Claimed sender", signature.Agent ?? "none");
            Row(html, "Covers", string.Join(' ', signature.Covered));
        }

        foreach (var name in Shown.Where(request.Headers.ContainsKey))
        {
            Row(html, name + " header", request.Headers[name].ToString());
        }

        return html.Append("</dl><footer>This site tests a signature checker. It records nothing about unsigned visits. ")
            .Append("For signed visits it logs the result and the claimed sender.</footer></body></html>").ToString();
    }

    private static void Row(StringBuilder html, string name, string value) =>
        html.Append("<dt>").Append(Encode(name)).Append("</dt><dd>").Append(Encode(value)).Append("</dd>");

    private static string Encode(string text) => WebUtility.HtmlEncode(text);
}
