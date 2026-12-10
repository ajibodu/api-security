using System.Text;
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

    public async Task SetAsync(string identifier, string token, int activityWindowMinute)
    {
        await cache.SetStringAsync(
            Key(identifier),
            token,
            new DistributedCacheEntryOptions
            {
                SlidingExpiration = TimeSpan.FromMinutes(activityWindowMinute)
            });
    }

    public async Task<(bool, string?)> TryGetValueAsync(string identifier)
    {
        var token = await cache.GetStringAsync(Key(identifier));
        return (token is not null, token);
    }

    public async Task UpdateActivityAsync(string identifier, int activityWindowMinute)
    {
        // RefreshAsync resets the sliding expiration window without re-serialising the value.
        // Works correctly with Microsoft.Extensions.Caching.StackExchangeRedis and SQL Server.
        await cache.RefreshAsync(Key(identifier));
    }
    
    public async Task RemoveAsync(string identifier) =>
        await cache.RemoveAsync(Key(identifier));

    private string Key(string identifier) => $"{KeyPrefix}:{identifier}";
}
