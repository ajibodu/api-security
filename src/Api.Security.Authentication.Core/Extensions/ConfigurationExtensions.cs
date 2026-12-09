using Microsoft.Extensions.Configuration;

namespace Api.Security.Authentication.Core.Extensions;

/// <summary>
/// Extension methods for <see cref="IConfiguration"/> to simplify strongly-typed section binding.
/// </summary>
public static class ConfigurationExtensions
{
    /// <summary>
    /// Gets a required configuration section and binds it to <typeparamref name="T"/>.
    /// Throws <see cref="InvalidOperationException"/> if the section is missing or cannot be bound.
    /// </summary>
    public static T GetRequiredSection<T>(this IConfiguration configuration, string sectionName)
        where T : class
    {
        var section = configuration.GetRequiredSection(sectionName);
        var config = section.Get<T>();

        if (config is null)
            throw new InvalidOperationException(
                $"Failed to bind section '{sectionName}' to type '{typeof(T).Name}'. " +
                "Ensure the section exists and all required properties are set.");

        return config;
    }
}
