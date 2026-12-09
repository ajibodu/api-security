using Api.Security.Authentication.Scheme.Models;

namespace Api.Security.Authentication.Scheme;

/// <summary>Validates a username + password credential.</summary>
public interface IBasicAuthenticationService
{
    Task<AuthResponse> Authenticate(string username, string password);
}
