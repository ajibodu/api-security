namespace Api.Security.Authentication.Core;

/// <summary>
/// Well-known claim type constants used across the authentication system.
/// </summary>
// Improvement: make this static — it only contains constants and should not be instantiated.
public static class SystemClaim
{
    /// <summary>JWT version claim used to track token refreshes.</summary>
    public const string JwtVersion = "ver";

    /// <summary>
    /// The unique identifier claim embedded in every JWT.
    /// Used as the session store key for session management.
    /// </summary>
    public const string Identifier = "identifier";
}
