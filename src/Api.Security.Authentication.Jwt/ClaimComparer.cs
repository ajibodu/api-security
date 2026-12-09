namespace Api.Security.Authentication.Jwt;

/// <summary>
/// Compares two <see cref="System.Security.Claims.Claim"/> instances by <c>Type</c> and <c>Value</c>.
/// Used when comparing the non-standard claims of two JWT tokens during session validation.
/// </summary>
internal sealed class ClaimComparer : IEqualityComparer<System.Security.Claims.Claim>
{
    public static readonly ClaimComparer Instance = new();

    public bool Equals(System.Security.Claims.Claim? x, System.Security.Claims.Claim? y) =>
        x?.Type == y?.Type && x?.Value == y?.Value;

    public int GetHashCode(System.Security.Claims.Claim obj) =>
        HashCode.Combine(obj.Type, obj.Value);
}
