using Microsoft.Extensions.DependencyInjection;

namespace Api.Security.Authentication.Core;

/// <summary>
/// Provides a builder for composing authentication schemes (JWT, Basic, API-Key, etc.).
/// </summary>
public class AuthenticationBuilder(IServiceCollection services)
{
    /// <summary>
    /// The underlying service collection used to register authentication services.
    /// </summary>
    public readonly IServiceCollection Services = services;

    /// <summary>
    /// Sets the scheme used when an endpoint does not name one (<c>[Authorize]</c> without
    /// <c>AuthenticationSchemes</c>, <c>RequireAuthorization()</c>). Needed once more than one scheme is
    /// registered: ASP.NET Core only picks a default by itself when exactly one exists.
    /// Endpoints without <c>[Authorize]</c> stay anonymous; other schemes are still used by naming them,
    /// e.g. <c>[Authorize(AuthenticationSchemes = "ApiKey")]</c>.
    /// </summary>
    /// <param name="scheme">A registered scheme name. Defaults to <c>"Bearer"</c> (<c>JwtBearerDefaults.AuthenticationScheme</c>).</param>
    public AuthenticationBuilder WithDefaultScheme(string scheme = "Bearer")
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(scheme);
        Services.AddAuthentication(scheme);
        return this;
    }
}
