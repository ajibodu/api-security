using Api.Security.Authentication.Core.SessionManger;

namespace SampleApiWithJwt;

public class SessionManager : ISessionManager
{
    public Task SetAsync(string identifier, string token, int activityWindowMinute, CancellationToken cancellationToken = default)
    {
        throw new NotImplementedException();
    }

    public Task<(bool, string?)> TryGetValueAsync(string identifier, CancellationToken cancellationToken = default)
    {
        throw new NotImplementedException();
    }

    public Task UpdateActivityAsync(string identifier, int activityWindowMinute, CancellationToken cancellationToken = default)
    {
        throw new NotImplementedException();
    }

    public Task RemoveAsync(string identifier, CancellationToken cancellationToken = default)
    {
        throw new NotImplementedException();
    }
}