using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Hosting;

namespace Api.Security.Authentication.Core.SessionManger;

/// <summary>
/// Built-in in-memory implementation of <see cref="ISessionManager"/> backed by <see cref="IMemoryCache"/>.
/// </summary>
/// <remarks>
/// Suitable for single-instance (non-distributed) deployments.
/// <c>UseMemorySessionManager()</c>.
/// </remarks>
internal sealed class MemorySessionManager(IMemoryCache cache, IHostEnvironment env) : ISessionManager
{
    private string KeyPrefix => $"{env.ApplicationName}:session";

    public Task SetAsync(string identifier, string token, int activityWindowMinute, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        cache.Set(Key(identifier), token, new MemoryCacheEntryOptions
        {
            SlidingExpiration = TimeSpan.FromMinutes(activityWindowMinute)
        });
        return Task.CompletedTask;
    }

    public Task<(bool, string?)> TryGetValueAsync(string identifier, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var found = cache.TryGetValue(Key(identifier), out string? cached);
        return Task.FromResult((found, cached));
    }

    public Task UpdateActivityAsync(string identifier, int activityWindowMinute, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (cache.TryGetValue(Key(identifier), out string? token))
        {
            cache.Set(Key(identifier), token, new MemoryCacheEntryOptions
            {
                SlidingExpiration = TimeSpan.FromMinutes(activityWindowMinute)
            });
        }

        return Task.CompletedTask;
    }

    public Task RemoveAsync(string identifier, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        cache.Remove(Key(identifier));
        return Task.CompletedTask;
    }

    private string Key(string identifier) => $"{KeyPrefix}:{identifier}";
}
