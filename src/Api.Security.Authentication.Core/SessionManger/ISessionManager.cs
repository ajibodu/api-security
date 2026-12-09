namespace Api.Security.Authentication.Core.SessionManger;

/// <summary>
/// Defines the contract for managing user sessions in a distributed or in-memory store.
/// </summary>
public interface ISessionManager
{
    /// <summary>Stores a session token for the given identifier with a sliding activity window.</summary>
    Task SetAsync(string identifier, string token, int activityWindowMinute);

    /// <summary>
    /// Attempts to retrieve the session token for the given identifier.
    /// </summary>
    /// <remarks>
    /// The <c>out</c> token parameter is an async workaround; consider returning
    /// <c>Task&lt;(bool, string?)&gt;</c> in a future refactor for fully async idiomatic usage.
    /// </remarks>
    Task<bool> TryGetValue(string identifier, out string token);

    /// <summary>Resets the activity window for the given identifier (sliding expiration).</summary>
    Task UpdateActivityAsync(string identifier, int activityWindowMinute);

    /// <summary>Removes the session for the given identifier (logout / force-logout).</summary>
    Task RemoveAsync(string identifier);
}
