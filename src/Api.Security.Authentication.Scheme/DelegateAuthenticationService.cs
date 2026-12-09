using Api.Security.Authentication.Scheme.Models;

namespace Api.Security.Authentication.Scheme;

/// <summary>
/// Adapter that wraps a <c>Func&lt;string, string, Task&lt;AuthResponse&gt;&gt;</c> delegate
/// as an <see cref="IBasicAuthenticationService"/> and an
/// <c>Func&lt;string, Task&lt;AuthResponse&gt;&gt;</c> delegate
/// as an <see cref="IKeyAuthenticationService"/>.
/// Useful for simple inline configuration without a full service class.
/// </summary>
public class DelegateBasicAuthenticationService(
    Func<string, string, Task<AuthResponse>> authenticateFunc) : IBasicAuthenticationService
{
    public Task<AuthResponse> Authenticate(string username, string password) =>
        authenticateFunc(username, password);
}

public class DelegateKeyAuthenticationService(
    Func<string, Task<AuthResponse>> authenticateFunc) : IKeyAuthenticationService
{
    public Task<AuthResponse> Authenticate(string key) =>
        authenticateFunc(key);
}
