using Microsoft.AspNetCore.Http;

namespace Api.Security.Authentication.Jwt.Configurations;

/// <summary>
/// JWT authentication configuration settings.
/// </summary>
public class JwtConfiguration
{
    /// <summary>Secret key used to sign JWT tokens (minimum 32 characters / 256 bits).</summary>
    public required string SecretKey { get; set; }

    /// <summary>The issuer claim value (typically your application or service name).</summary>
    public required string Issuer { get; set; }

    /// <summary>The audience claim value (typically your API identifier).</summary>
    public required string Audience { get; set; }

    /// <summary>Token expiration time in minutes.</summary>
    public int ExpirationInMinutes { get; set; }

    /// <summary>
    /// Optional list of path prefixes for which the JWT rewrite middleware should apply
    /// (e.g., SignalR / WebSocket endpoints that send the token via query string or cookie).
    /// </summary>
    public IEnumerable<PathString>? Type { get; set; }

    /// <summary>Optional session configuration. When set, server-side session validation is enabled.</summary>
    public UserSessionConfiguration? Session { get; set; }

    /// <summary>
    /// Validates the configuration and throws if any required setting is missing or invalid.
    /// </summary>
    public void EnsureIsValid()
    {
        if (string.IsNullOrWhiteSpace(SecretKey))
            throw new ArgumentNullException(nameof(SecretKey));
        if (string.IsNullOrWhiteSpace(Issuer))
            throw new ArgumentNullException(nameof(Issuer));
        if (string.IsNullOrWhiteSpace(Audience))
            throw new ArgumentNullException(nameof(Audience));
        if (ExpirationInMinutes <= 0)
            throw new ArgumentException("ExpirationInMinutes must be greater than zero.", nameof(ExpirationInMinutes));
    }
}

/// <summary>Server-side user session options for sliding-window expiration.</summary>
public class UserSessionConfiguration
{
    /// <summary>
    /// Sliding expiration window in minutes.
    /// Each validated request resets the expiry by this amount.
    /// </summary>
    public int ActivityWindowMinutes { get; set; }
}
