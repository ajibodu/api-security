using Api.Security.Authentication.Core;

namespace Api.Security.Authentication.Scheme;

/// <summary>
/// Marker interface for scheme-based (Basic / API-Key) current-user resolution.
/// Extends <see cref="IClaimResolver"/> for claim access.
/// </summary>
/// <remarks>
/// Improvement: add scheme-specific members (e.g. <c>string UserName</c>) as the need arises.
/// </remarks>
public interface ICurrentUser : IClaimResolver;
