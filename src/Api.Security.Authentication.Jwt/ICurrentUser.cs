using Api.Security.Authentication.Core;
using Api.Security.Authentication.Jwt.Models;

namespace Api.Security.Authentication.Jwt;

/// <summary>
/// Extends <see cref="IClaimResolver"/> with JWT-specific operations for the current user.
/// </summary>
public interface ICurrentUser : IClaimResolver
{
    /// <summary>The UTC date/time the token was issued.</summary>
    DateTimeOffset IssuedDateTime { get; }

    /// <summary>The UTC date/time the token expires.</summary>
    DateTimeOffset ExpirationDateTime { get; }

    /// <summary>Generates a signed JWT from the supplied claims and optionally persists the session.</summary>
    Task<TokenResponse> GenerateJwt(IList<CustomClaim> jwtClaims, CancellationToken cancellationToken = default);

    /// <summary>Validates a JWT token signature and lifetime without relying on HttpContext.</summary>
    bool VerifyJwtAsync(string jwtToken, bool validateLifetime = true);

    /// <summary>Extracts and returns the claims embedded inside a JWT token string.</summary>
    IList<CustomClaim> GetJwtClaimsAsync(string jwtToken, bool allowReadingFromExpiredToken = true);

    /// <summary>Revokes the session for the currently authenticated user.</summary>
    Task RevokeJwtAsync(CancellationToken cancellationToken = default);

    /// <summary>Revokes the session for a specific <paramref name="identifier"/> (admin / force-logout).</summary>
    Task RevokeJwtAsync(string identifier, CancellationToken cancellationToken = default);
}
