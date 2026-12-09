using Microsoft.AspNetCore.Authentication;

namespace Api.Security.Authentication.Scheme.Configurations;

/// <summary>Contract for API-key scheme options that carry the header name.</summary>
public interface IKeyConfiguration
{
    string HeaderName { get; set; }
}

/// <summary>
/// Authentication scheme options for the API-key handler.
/// Carries the header name that should be inspected for the key.
/// </summary>
public class KeyConfiguration : AuthenticationSchemeOptions, IKeyConfiguration
{
    public string HeaderName { get; set; } = string.Empty;
}

/// <summary>Static header-name / header-value configuration for API-key authentication.</summary>
public record SimpleKeyConfiguration(string HeaderName, string HeaderValue);
