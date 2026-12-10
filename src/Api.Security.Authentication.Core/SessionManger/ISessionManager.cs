namespace Api.Security.Authentication.Core.SessionManger;

/// <summary>
/// Defines the contract for managing user sessions in a distributed or in-memory store.
/// </summary>
public interface ISessionManager
{
    /// <summary>Stores a session token for the given identifier with a sliding activity window.</summary>
    Task SetAsync(string identifier, string token, int activityWindowMinute, CancellationToken cancellationToken = default);

    /// <summary>
    /// Attempts to retrieve the session token for the given identifier.
    /// </summary>
    /// <returns>Whether a session was found, and its token (<c>null</c> when not found).</returns>
    Task<(bool, string?)> TryGetValueAsync(string identifier, CancellationToken cancellationToken = default);

    /// <summary>Resets the activity window for the given identifier (sliding expiration).</summary>
    Task UpdateActivityAsync(string identifier, int activityWindowMinute, CancellationToken cancellationToken = default);

    /// <summary>Removes the session for the given identifier (logout / force-logout).</summary>
    Task RemoveAsync(string identifier, CancellationToken cancellationToken = default);
}
