using Api.Security.Authentication.Core;
using Microsoft.AspNetCore.Http;

namespace Api.Security.Authentication.Scheme;

/// <summary>
/// Scheme-based implementation of <see cref="ICurrentUser"/>.
/// Resolves claims from the HTTP context for Basic / API-Key authenticated requests.
/// </summary>
public class CurrentUser(IHttpContextAccessor context) : ClaimResolver(context), ICurrentUser;
