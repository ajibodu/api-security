using System.Security.Claims;
using System.Text.Encodings.Web;
using Api.Security.Authentication.Scheme.Configurations;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Api.Security.Authentication.Scheme.Handlers;

/// <summary>
/// ASP.NET Core authentication handler for the API-key scheme.
/// Reads the key from a configurable header and delegates validation
/// to <see cref="IKeyAuthenticationService"/>.
/// </summary>
public class KeyAuthenticationHandler(
    IOptionsMonitor<KeyConfiguration> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    IKeyAuthenticationService authenticationService)
    : AuthenticationHandler<KeyConfiguration>(options, logger, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue(Options.HeaderName, out var headerValue)
            || string.IsNullOrEmpty(headerValue))
            return AuthenticateResult.Fail($"Missing '{Options.HeaderName}' header.");

        var authResult = await authenticationService.Authenticate(headerValue.ToString());
        if (!authResult.IsValid)
            return AuthenticateResult.Fail("Invalid API key.");

        var claims = authResult.Claims?.Count > 0
            ? authResult.Claims.Select(c => new Claim(c.Key, c.Value)).ToArray()
            : new[]
            {
                new Claim(ClaimTypes.Name, "AuthenticatedUser"),
                new Claim(Options.HeaderName, headerValue.ToString())
            };

        var identity = new ClaimsIdentity(claims, Scheme.Name);
        var principal = new ClaimsPrincipal(identity);
        return AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme.Name));
    }
}
