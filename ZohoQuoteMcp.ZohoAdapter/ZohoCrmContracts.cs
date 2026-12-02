using System.Text.Json;

public enum ZohoCrmModule
{
    Products,
    Accounts,
    Quotes
}

public sealed record SaveZohoConnection(string ConnectionId, string ZohoUserId, string ZohoZuid, string OrganizationId, string RefreshToken, string ApiBaseUrl, string AccountsBaseUrl);
public sealed record SearchRecord(string Id, string Name, decimal? UnitPrice, string? QuoteNumber = null, decimal? Total = null, string? Status = null, string? ValidTill = null);

public interface IZohoCrmClient
{
    Task<IReadOnlyList<SearchRecord>> SearchAsync(string connectionId, ZohoCrmModule module, string name, CancellationToken ct);
    Task<JsonElement> GetRecordAsync(string connectionId, ZohoCrmModule module, string id, CancellationToken ct);
}

public interface IZohoConnectionRepository
{
    Task<ZohoConnection?> GetByIdAsync(string connectionId, CancellationToken ct);
    Task SaveAsync(ZohoConnection connection, CancellationToken ct);
    Task DeleteAsync(string connectionId, CancellationToken ct);
}

public interface IZohoAccessTokenProvider
{
    Task<string> GetAccessTokenAsync(ZohoConnection connection, CancellationToken ct);
}
