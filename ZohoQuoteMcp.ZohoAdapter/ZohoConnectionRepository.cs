using Microsoft.Extensions.Caching.Memory;

public sealed class ZohoConnectionRepository(IMemoryCache cache) : IZohoConnectionRepository
{
    private static readonly TimeSpan SessionTimeout = TimeSpan.FromMinutes(10);
    private static string CacheKey(string connectionId) => $"zoho-connection:{connectionId}";

    public Task<ZohoConnection?> GetByIdAsync(string connectionId, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var key = CacheKey(connectionId);
        if (!cache.TryGetValue(key, out ZohoConnection? connection))
            return Task.FromResult<ZohoConnection?>(null);

        // Sliding expiration models a 10-minute idle session for this demo.
        cache.Set(key, connection, new MemoryCacheEntryOptions { SlidingExpiration = SessionTimeout });
        return Task.FromResult(connection);
    }

    public Task SaveAsync(ZohoConnection connection, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        cache.Set(CacheKey(connection.ConnectionId), connection,
            new MemoryCacheEntryOptions { SlidingExpiration = SessionTimeout });
        return Task.CompletedTask;
    }

    public Task DeleteAsync(string connectionId, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        cache.Remove(CacheKey(connectionId));
        return Task.CompletedTask;
    }
}
