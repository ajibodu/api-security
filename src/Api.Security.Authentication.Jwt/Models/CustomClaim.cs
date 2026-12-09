
namespace Api.Security.Authentication.Jwt.Models;

/// <summary>
/// Represents a single JWT claim with type, value, value-type, and an optional
/// flag to mark it as the unique identifier used for session management.
/// </summary>
public record CustomClaim(
    string Type,
    string Value,
    string ValueType = CustomClaimValueTypes.String,
    bool IsUniqueId = false)
{
    public string Type { get; set; } = Type;
    public string Value { get; set; } = Value;
    public string ValueType { get; set; } = ValueType;

    /// <summary>
    /// When <c>true</c>, this claim's value is used as the session store key.
    /// Exactly one claim per token must be marked as unique.
    /// </summary>
    public bool IsUniqueId { get; set; } = IsUniqueId;
}
