using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Api.Security.Authentication.Scheme.Handlers;

/// <summary>
/// ASP.NET Core authentication handler for the HTTP Basic authentication scheme.
/// Decodes the <c>Authorization: Basic &lt;base64&gt;</c> header and delegates
/// credential validation to <see cref="IBasicAuthenticationService"/>.
/// </summary>
public class BasicAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    IBasicAuthenticationService authenticationService)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue("Authorization", out var headerValue)
            || string.IsNullOrEmpty(headerValue))
            return AuthenticateResult.Fail("Missing Authorization header.");

        try
        {
            var authHeader = AuthenticationHeaderValue.Parse(headerValue.ToString());
            if (authHeader.Parameter is null)
                return AuthenticateResult.Fail("Basic Authorization parameter is missing.");

            var credentialBytes = Convert.FromBase64String(authHeader.Parameter);
            var credentials = Encoding.UTF8.GetString(credentialBytes).Split(':', 2);
            if (credentials.Length < 2)
                return AuthenticateResult.Fail("Invalid Basic Authorization format.");

            var username = credentials[0];
            var password = credentials[1];

            var authResult = await authenticationService.Authenticate(username, password);
            if (!authResult.IsValid)
                return AuthenticateResult.Fail("Invalid username or password.");

            var claims = authResult.Claims?.Count > 0
                ? authResult.Claims.Select(c => new Claim(c.Key, c.Value)).ToArray()
                : new[]
                {
                    new Claim(ClaimTypes.NameIdentifier, username),
                    new Claim(ClaimTypes.Name, username)
                };

            var identity = new ClaimsIdentity(claims, Scheme.Name);
            var principal = new ClaimsPrincipal(identity);
            return AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme.Name));
        }
        catch
        {
            return AuthenticateResult.Fail("Invalid Authorization header.");
        }
    }
}
