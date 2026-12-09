using System.Security.Claims;
using Microsoft.AspNetCore.Http;

namespace Api.Security.Authentication.Core;

/// <summary>
/// Provides base functionality for accessing claims of the current authenticated user.
/// </summary>
public class ClaimResolver : IClaimResolver
{
    private readonly IEnumerable<Claim> _claims = [];

    /// <summary>
    /// Initializes a new instance of <see cref="ClaimResolver"/> using the HTTP context accessor.
    /// </summary>
    public ClaimResolver(IHttpContextAccessor context)
    {
        if (context?.HttpContext == null)
            return;
        _claims = context.HttpContext.User.Claims;
    }

    public string? GetClaimValue(string claimType) =>
        _claims.FirstOrDefault(c => c.Type == claimType)?.Value;

    public IEnumerable<string> GetClaimValues(string claimType) =>
        _claims.Where(c => c.Type == claimType).Select(c => c.Value);

    public string GetRequiredClaimValue(string claimType) =>
        _claims.First(c => c.Type == claimType).Value;

    public T? GetClaimValue<T>(string claimType, Func<string, T> converter)
    {
        var value = _claims.FirstOrDefault(c => c.Type == claimType)?.Value;
        return value != null ? converter(value) : default;
    }

    public IEnumerable<T> GetClaimsValue<T>(string claimType, Func<IEnumerable<string>, IEnumerable<T>> converter)
    {
        var values = _claims.Where(c => c.Type == claimType).Select(c => c.Value);
        return converter(values);
    }

    public T GetRequiredClaimValue<T>(string claimType, Func<string, T> converter)
    {
        var value = _claims.First(c => c.Type == claimType).Value;
        return converter(value);
    }
}
