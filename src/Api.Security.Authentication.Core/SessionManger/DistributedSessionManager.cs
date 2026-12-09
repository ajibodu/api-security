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

    public Task SetAsync(string identifier, string token, int activityWindowMinute) =>
        cache.SetAsync(
            Key(identifier),
            Encoding.UTF8.GetBytes(token),
            new DistributedCacheEntryOptions
            {
                SlidingExpiration = TimeSpan.FromMinutes(activityWindowMinute)
            });

    public Task<bool> TryGetValue(string identifier, out string token)
    {
        var bytes = cache.Get(Key(identifier));
        token = bytes is not null ? Encoding.UTF8.GetString(bytes) : string.Empty;
        return Task.FromResult(bytes is not null);
    }

    public Task UpdateActivityAsync(string identifier, int activityWindowMinute) =>
        // RefreshAsync resets the sliding expiration window without re-serialising the value.
        // Works correctly with Microsoft.Extensions.Caching.StackExchangeRedis and SQL Server.
        cache.RefreshAsync(Key(identifier));

    public Task RemoveAsync(string identifier) =>
        cache.RemoveAsync(Key(identifier));

    private string Key(string identifier) => $"{KeyPrefix}:{identifier}";
}
