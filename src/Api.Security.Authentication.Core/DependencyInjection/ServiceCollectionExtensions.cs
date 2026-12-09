using System.Reflection;
using Microsoft.Extensions.DependencyInjection;

namespace Api.Security.Authentication.Core.DependencyInjection;

/// <summary>
/// Extension methods for automatically scanning and registering service implementations.
/// </summary>
public static class ServiceCollectionExtensions
{
    /// <summary>
    /// Scans all loaded assemblies for concrete implementations of <typeparamref name="TInterface"/>
    /// and registers them with the specified <paramref name="lifetime"/>.
    /// </summary>
    /// <typeparam name="TInterface">The interface to scan for. Must be an interface type.</typeparam>
    /// <param name="services">The service collection to register with.</param>
    /// <param name="lifetime">The service lifetime (default: <see cref="ServiceLifetime.Scoped"/>).</param>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="services"/> is null.</exception>
    /// <exception cref="ArgumentException">Thrown if <typeparamref name="TInterface"/> is not an interface.</exception>
    public static void FindAndRegisterServices<TInterface>(
        this IServiceCollection services,
        ServiceLifetime lifetime = ServiceLifetime.Scoped)
    {
        ArgumentNullException.ThrowIfNull(services);

        var interfaceType = typeof(TInterface);
        if (!interfaceType.IsInterface)
            throw new ArgumentException($"{nameof(TInterface)} must be an interface type");

        var libraryAssembly = interfaceType.Assembly;
        var assemblies = AppDomain.CurrentDomain.GetAssemblies()
            .Where(a => a.GetReferencedAssemblies().Any(r => r.FullName == libraryAssembly.FullName))
            .ToList();

        var entryAssembly = Assembly.GetEntryAssembly();
        if (entryAssembly != null) assemblies.Add(entryAssembly);

        var executingAssembly = Assembly.GetExecutingAssembly();
        if (executingAssembly != null) assemblies.Add(executingAssembly);

        assemblies = assemblies.Distinct().ToList();

        foreach (var assembly in assemblies)
        {
            var implementationTypes = assembly.GetTypes()
                .Where(t => t is { IsInterface: false, IsAbstract: false }
                            && interfaceType.IsAssignableFrom(t));

            foreach (var implementationType in implementationTypes)
            {
                switch (lifetime)
                {
                    case ServiceLifetime.Singleton:
                        services.AddSingleton(interfaceType, implementationType);
                        break;
                    case ServiceLifetime.Scoped:
                        services.AddScoped(interfaceType, implementationType);
                        break;
                    case ServiceLifetime.Transient:
                        services.AddTransient(interfaceType, implementationType);
                        break;
                    default:
                        throw new ArgumentOutOfRangeException(nameof(lifetime), lifetime, null);
                }
            }
        }
    }
}
