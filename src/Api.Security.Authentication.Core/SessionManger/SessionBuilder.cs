using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;

namespace Api.Security.Authentication.Core.SessionManger;

/// <summary>
/// Scoped builder for configuring server-side session management within JWT bearer authentication.
/// Obtained via the <c>configureSession</c> parameter of <c>WithJwtBearer()</c>.
/// </summary>
public sealed class SessionBuilder(IServiceCollection services)
{
    /// <summary>
    /// Registers the built-in <see cref="MemorySessionManager"/> backed by <see cref="IMemoryCache"/>.
    /// Suitable for single-instance deployments.
    /// </summary>
    /// <exception cref="InvalidOperationException">
    /// Thrown when an <see cref="ISessionManager"/> is already registered.
    /// </exception>
    public SessionBuilder UseMemory()
    {
        GuardAgainstDuplicate();
        services.AddMemoryCache();
        services.AddSingleton<ISessionManager, MemorySessionManager>();
        return this;
    }

    /// <summary>
    /// Registers the built-in <see cref="DistributedSessionManager"/> using whichever
    /// <c>IDistributedCache</c> is already in the container (Redis, SQL Server, NCache, etc.).
    /// </summary>
    /// <remarks>
    /// The caller is responsible for registering an <c>IDistributedCache</c> implementation
    /// before or after <c>WithJwtBearer()</c> — e.g. <c>services.AddStackExchangeRedisCache(...)</c>.
    /// </remarks>
    /// <exception cref="InvalidOperationException">
    /// Thrown when an <see cref="ISessionManager"/> is already registered.
    /// </exception>
    public SessionBuilder UseDistributed()
    {
        GuardAgainstDuplicate();
        services.AddSingleton<ISessionManager, DistributedSessionManager>();
        return this;
    }

    private void GuardAgainstDuplicate()
    {
        // Protects against calling more than one Use* method in the same configureSession lambda,
        // e.g. session => { session.UseMemory(); session.UseDistributed(); }.
        // Duplicates from outside WithJwtBearer are caught earlier in ValidateAndConfigureJwt.
        if (services.Any(s => s.ServiceType == typeof(ISessionManager)))
            throw new InvalidOperationException(
                $"An {nameof(ISessionManager)} implementation is already registered. " +
                "Only one Use* method may be called per configureSession delegate.");
    }
}
