using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Hosting;

namespace Api.Security.Authentication.Core.SessionManger;

/// <summary>
/// Built-in distributed implementation of <see cref="ISessionManager"/> backed by <see cref="IDistributedCache"/>.
/// </summary>
/// <remarks>
/// Suitable for multi-node / horizontally-scaled deployments.
/// The underlying store (Redis, SQL Server, etc.) is determined by whichever
/// <see cref="IDistributedCache"/> implementation is registered in the container —
/// this class is completely store-agnostic.
/// </remarks>
internal sealed class DistributedSessionManager(IDistributedCache cache, IHostEnvironment env) : ISessionManager
{
    private string KeyPrefix => $"{env.ApplicationName}:session";

    public Task SetAsync(string identifier, string token, int activityWindowMinute, CancellationToken cancellationToken = default) =>
        cache.SetStringAsync(
            Key(identifier),
            token,
            new DistributedCacheEntryOptions
            {
                SlidingExpiration = TimeSpan.FromMinutes(activityWindowMinute)
            },
            cancellationToken);

    public async Task<(bool, string?)> TryGetValueAsync(string identifier, CancellationToken cancellationToken = default)
    {
        var token = await cache.GetStringAsync(Key(identifier), cancellationToken);
        return (token is not null, token);
    }

    public Task UpdateActivityAsync(string identifier, int activityWindowMinute, CancellationToken cancellationToken = default) =>
        // RefreshAsync resets the sliding expiration window without re-serialising the value.
        // Works correctly with Microsoft.Extensions.Caching.StackExchangeRedis and SQL Server.
        cache.RefreshAsync(Key(identifier), cancellationToken);

    public Task RemoveAsync(string identifier, CancellationToken cancellationToken = default) =>
        cache.RemoveAsync(Key(identifier), cancellationToken);

    private string Key(string identifier) => $"{KeyPrefix}:{identifier}";
}
