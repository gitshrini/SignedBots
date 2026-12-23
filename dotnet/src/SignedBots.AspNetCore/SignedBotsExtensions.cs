using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace SignedBots.AspNetCore;

/// <summary>Adds bot signature checks to an ASP.NET Core app.</summary>
public static class SignedBotsExtensions
{
    private const string AcceptSignature =
        "sig1=(\"@authority\" \"@method\" \"@path\" \"signature-agent\";key=\"sig1\");created;expires;keyid;tag=\"" + BotVerifier.Tag + "\"";

    /// <summary>Registers the verifier.</summary>
    public static IServiceCollection AddSignedBots(this IServiceCollection services, Action<BotVerifierOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.Configure(configure);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<IDirectoryFetcher, HttpDirectoryFetcher>();
        services.TryAddSingleton(p => new BotVerifier(
            p.GetRequiredService<IOptions<BotVerifierOptions>>().Value,
            p.GetRequiredService<IDirectoryFetcher>(),
            p.GetRequiredService<TimeProvider>()));
        return services;
    }

    /// <summary>
    /// Checks each request and stores the answer, which <see cref="GetSignedBot"/> returns. It never blocks a request.
    /// Behind a proxy, add the forwarded headers middleware first, so that the scheme and host are the ones the bot used.
    /// </summary>
    public static IApplicationBuilder UseSignedBots(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.Use(async (context, next) =>
        {
            var verifier = context.RequestServices.GetRequiredService<BotVerifier>();
            context.Features.Set(await verifier.VerifyAsync(ToSignedRequest(context.Request), context.RequestAborted).ConfigureAwait(false));
            await next(context).ConfigureAwait(false);
        });
    }

    /// <summary>Returns the answer for this request.</summary>
    /// <exception cref="InvalidOperationException"><see cref="UseSignedBots"/> has not run.</exception>
    public static BotResult GetSignedBot(this HttpContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        return context.Features.Get<BotResult>()
            ?? throw new InvalidOperationException("Call app.UseSignedBots() before using the result.");
    }

    /// <summary>Refuses requests to these endpoints with status 403 unless a trusted bot signed them.</summary>
    public static TBuilder RequireSignedBot<TBuilder>(this TBuilder builder)
        where TBuilder : IEndpointConventionBuilder
    {
        // Wrapping the endpoint itself, rather than adding an endpoint filter, also covers controllers and Razor Pages.
        builder.Add(endpoint =>
        {
            var next = endpoint.RequestDelegate ?? throw new InvalidOperationException("The endpoint has no handler to protect.");
            endpoint.RequestDelegate = context =>
            {
                if (context.GetSignedBot().Status == BotStatus.Verified)
                {
                    return next(context);
                }

                context.Response.Headers["Accept-Signature"] = AcceptSignature;
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                return Task.CompletedTask;
            };
        });
        return builder;
    }

    private static SignedRequest ToSignedRequest(HttpRequest request)
    {
        var target = request.HttpContext.Features.Get<IHttpRequestFeature>()?.RawTarget;
        var headers = request.Headers.SelectMany(h => h.Value, (h, value) => KeyValuePair.Create(h.Key, value ?? ""));
        return new(request.Method, request.Scheme, request.Host.Value ?? "", target, headers);
    }
}
