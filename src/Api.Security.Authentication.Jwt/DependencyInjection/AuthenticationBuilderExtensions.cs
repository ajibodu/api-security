using System.IdentityModel.Tokens.Jwt;
using System.Text;
using Api.Security.Authentication.Core;
using Api.Security.Authentication.Core.SessionManger;
using Api.Security.Authentication.Jwt.Configurations;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;

namespace Api.Security.Authentication.Jwt.DependencyInjection;

public static class AuthenticationBuilderExtensions
{
    /// <summary>
    /// Adds JWT bearer authentication using a configuration delegate.
    /// </summary>
    public static AuthenticationBuilder WithJwtBearer(
        this AuthenticationBuilder builder,
        Action<JwtConfiguration> configureOptions,
        Action<SessionBuilder>? session = null,
        AuthReWriteConfig? reWriteConfig = null)
    {
        var jwtConfiguration = new JwtConfiguration
        {
            SecretKey = string.Empty,
            Issuer = string.Empty,
            Audience = string.Empty
        };

        configureOptions(jwtConfiguration);
        ValidateAndConfigureJwt(builder, jwtConfiguration, session, reWriteConfig);
        return builder;
    }

    /// <summary>
    /// Adds JWT bearer authentication using a pre-built <see cref="JwtConfiguration"/> instance.
    /// </summary>
    public static AuthenticationBuilder WithJwtBearer(
        this AuthenticationBuilder builder,
        JwtConfiguration jwtConfiguration,
        Action<SessionBuilder>? session = null,
        AuthReWriteConfig? reWriteConfig = null)
    {
        builder.Services.Configure<JwtConfiguration>(options =>
        {
            options.SecretKey = jwtConfiguration.SecretKey;
            options.Issuer = jwtConfiguration.Issuer;
            options.Audience = jwtConfiguration.Audience;
            options.ExpirationInMinutes = jwtConfiguration.ExpirationInMinutes;
            options.Session = jwtConfiguration.Session;
        });

        ValidateAndConfigureJwt(builder, jwtConfiguration, session, reWriteConfig);
        return builder;
    }

    private static void ValidateAndConfigureJwt(
        AuthenticationBuilder builder,
        JwtConfiguration jwtConfiguration,
        Action<SessionBuilder>? session = null,
        AuthReWriteConfig? reWriteConfig = null)
    {
        if (jwtConfiguration is null) throw new ArgumentNullException(nameof(jwtConfiguration));
        jwtConfiguration.EnsureIsValid();

        // Register ClaimResolver only once
        if (builder.Services.All(s => s.ServiceType != typeof(IClaimResolver)))
            builder.Services.AddScoped<IClaimResolver, ClaimResolver>();

        // Register ICurrentUser only once (check by namespace to avoid duplicate registration)
        if (!builder.Services.Any(s =>
                s.ServiceType == typeof(ICurrentUser) &&
                s.ImplementationType?.Namespace == typeof(CurrentUser).Namespace))
            builder.Services.AddScoped<ICurrentUser, CurrentUser>();

        if (session != null)
        {
            // Explicit session configuration was provided.
            // Require the Session config block so HandleTokenValidated has ActivityWindowMinutes.
            if (jwtConfiguration.Session == null)
                throw new InvalidOperationException(
                    $"{nameof(JwtConfiguration)}.{nameof(JwtConfiguration.Session)} must be set " +
                    "when a session manager is configured via configureSession.");

            // Guard against an ISessionManager that was registered before this call
            // (e.g. manually via services.AddSingleton<ISessionManager, ...>()).
            // Intra-lambda duplicates (UseMemory + UseDistributed) are caught by SessionBuilder itself.
            if (builder.Services.Any(s => s.ServiceType == typeof(ISessionManager)))
                throw new InvalidOperationException(
                    $"An {nameof(ISessionManager)} implementation is already registered. " +
                    "Remove it before calling WithJwtBearer with a configureSession delegate.");

            session(new SessionBuilder(builder.Services));
        }
        // Without a session delegate, the caller must register an ISessionManager themselves
        // (e.g. services.AddScoped<ISessionManager, MySessionManager>()). It is resolved per request
        // in HandleTokenValidated, so registration order relative to this call does not matter.

        builder.Services.AddAuthentication().AddJwtBearer(options =>
        {
            options.TokenValidationParameters = new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidateAudience = true,
                ValidateLifetime = true,
                ValidateIssuerSigningKey = true,
                ValidIssuer = jwtConfiguration.Issuer,
                ValidAudience = jwtConfiguration.Audience,
                IssuerSigningKey = new SymmetricSecurityKey(
                    Encoding.UTF8.GetBytes(jwtConfiguration.SecretKey))
                //ClockSkew = TimeSpan.Zero // Optional: Adjust this to allow for some clock skew between client and server
            };

            options.Events = new JwtBearerEvents
            {
                OnTokenValidated = HandleTokenValidated(jwtConfiguration),
                OnMessageReceived = HandleMessageReceived(reWriteConfig)
            };
        });
    }

    // -------------------------------------------------------------------------
    // Event handlers
    // -------------------------------------------------------------------------

    private static Func<TokenValidatedContext, Task> HandleTokenValidated(JwtConfiguration jwtConfiguration)
    {
        return async context =>
        {
            if (jwtConfiguration.Session == null) return;

            var cancellationToken = context.HttpContext.RequestAborted;
            var sessionManager = context.HttpContext.RequestServices.GetRequiredService<ISessionManager>();
            var userId = context.Principal?.FindFirst(SystemClaim.Identifier)?.Value;
            var token = context.HttpContext.Request.Headers.Authorization
                .FirstOrDefault()?.Split(" ").Last();

            if (string.IsNullOrEmpty(userId) || string.IsNullOrEmpty(token))
            {
                context.Fail("Invalid token claims.");
                return;
            }

            var (found, activeToken) = await sessionManager.TryGetValueAsync(userId, cancellationToken);
            if (!found || activeToken is null)
            {
                context.Fail("Token is no longer valid.");
                return;
            }

            if (!EqualStandardClaimsEqual(activeToken, token))
            {
                context.Fail("Token is no longer valid.");
                return;
            }

            await sessionManager.UpdateActivityAsync(userId,
                jwtConfiguration.Session.ActivityWindowMinutes, cancellationToken);
        };
    }

    private static Func<MessageReceivedContext, Task> HandleMessageReceived(AuthReWriteConfig? reWriteConfig)
    {
        return context =>
        {
            if (reWriteConfig?.PathStrings == null) return Task.CompletedTask;

            var currentPath = context.HttpContext.Request.Path;
            if (!reWriteConfig.PathStrings.Any(p =>
                    currentPath.StartsWithSegments(p, StringComparison.OrdinalIgnoreCase)))
                return Task.CompletedTask;

            var tokenProvided = reWriteConfig.Token != null;
            var headersProvided = reWriteConfig.Headers is { Count: > 0 };

            if (!tokenProvided && !headersProvided)
            {
                context.Fail("Either a token or at least one header must be provided in the rewrite configuration.");
                return Task.CompletedTask;
            }

            if (reWriteConfig.Token != null)
            {
                var accessToken = ExtractFromContext(context, reWriteConfig.Token.From, reWriteConfig.Token.Key);
                if (!string.IsNullOrWhiteSpace(accessToken))
                    context.Token = accessToken;
            }

            foreach (var header in reWriteConfig.Headers)
            {
                var value = ExtractFromContext(context, header.Value.From, header.Value.Key);
                if (!string.IsNullOrWhiteSpace(value))
                    context.HttpContext.Request.Headers.TryAdd(header.Key, value);
            }

            return Task.CompletedTask;
        };
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private static string? ExtractFromContext(MessageReceivedContext context, Source source, string key) =>
        source switch
        {
            Source.Header => context.Request.Headers[key],
            Source.Query => context.Request.Query[key],
            Source.Cookie => context.Request.Cookies[key],
            _ => null
        };

    /// <summary>
    /// Compares two JWT tokens by their non-standard claims to detect token substitution.
    /// Standard claims (iat, iss, aud, exp, nbf, sub, jti) are excluded from comparison.
    /// </summary>
    private static bool EqualStandardClaimsEqual(string token1, string token2)
    {
        var handler = new JwtSecurityTokenHandler();
        var jwt1 = handler.ReadJwtToken(token1);
        var jwt2 = handler.ReadJwtToken(token2);

        var claims1 = jwt1.Claims
            .Where(c => !DefaultClaimTypesToExclude.Contains(c.Type))
            .OrderBy(c => c.Type).ThenBy(c => c.Value).ToList();

        var claims2 = jwt2.Claims
            .Where(c => !DefaultClaimTypesToExclude.Contains(c.Type))
            .OrderBy(c => c.Type).ThenBy(c => c.Value).ToList();

        return claims1.SequenceEqual(claims2, ClaimComparer.Instance);
    }

    private static readonly HashSet<string> DefaultClaimTypesToExclude =
    [
        JwtRegisteredClaimNames.Iat,
        JwtRegisteredClaimNames.Iss,
        JwtRegisteredClaimNames.Aud,
        JwtRegisteredClaimNames.Exp,
        JwtRegisteredClaimNames.Nbf,
        JwtRegisteredClaimNames.Sub,
        JwtRegisteredClaimNames.Jti
    ];
}