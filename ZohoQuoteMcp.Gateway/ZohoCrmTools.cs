using System.ComponentModel;
using System.Security.Claims;
using ModelContextProtocol.Server;

public sealed record SaveZohoConnection(string ConnectionId, string ZohoUserId, string ZohoZuid, string OrganizationId, string RefreshToken, string ApiBaseUrl, string AccountsBaseUrl);

public interface IZohoAdapterClient
{
    Task<string> GetAsync(string connectionId, string path, CancellationToken ct);
    Task SaveConnectionAsync(SaveZohoConnection connection, CancellationToken ct);
    Task DeleteConnectionAsync(string connectionId, CancellationToken ct);
}

[McpServerToolType]
public sealed class ZohoCrmTools(IZohoAdapterClient zoho, IHttpContextAccessor contextAccessor)
{
    [McpServerTool, Description("Search products in the connected user's Zoho CRM. Read-only; returns matching product IDs and unit prices.")]
    public Task<string> SearchProducts(string name, CancellationToken cancellationToken) =>
        SearchAsync(name, "products", "Product name", cancellationToken);

    [McpServerTool, Description("Search accounts in the connected user's Zoho CRM. Read-only.")]
    public Task<string> SearchAccounts(string name, CancellationToken cancellationToken) =>
        SearchAsync(name, "accounts", "Account name", cancellationToken);

    [McpServerTool, Description("Search quotes in the connected user's Zoho CRM by subject. Read-only.")]
    public Task<string> SearchQuotes(string subject, CancellationToken cancellationToken) =>
        SearchAsync(subject, "quotes", "Quote subject", cancellationToken);

    [McpServerTool, Description("Get the approved summary fields for a Zoho CRM product by its exact record ID. Read-only.")]
    public Task<string> GetProduct(string productId, CancellationToken cancellationToken) => GetRecordAsync(productId, "products", cancellationToken);

    [McpServerTool, Description("Get the approved summary fields for a Zoho CRM account by its exact record ID. Read-only.")]
    public Task<string> GetAccount(string accountId, CancellationToken cancellationToken) => GetRecordAsync(accountId, "accounts", cancellationToken);

    [McpServerTool, Description("Get the approved summary fields for a Zoho CRM quote by its exact record ID. Read-only.")]
    public Task<string> GetQuote(string quoteId, CancellationToken cancellationToken) => GetRecordAsync(quoteId, "quotes", cancellationToken);

    private Task<string> SearchAsync(string value, string route, string label, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 100 || value.Any(char.IsControl))
            throw new ArgumentException($"{label} must be 1-100 characters.");
        return zoho.GetAsync(ZohoConnectionId(), route + "?name=" + Uri.EscapeDataString(value.Trim()), ct);
    }

    private Task<string> GetRecordAsync(string id, string type, CancellationToken ct)
    {
        if (!IsZohoId(id)) throw new ArgumentException("Record ID must be a numeric Zoho CRM record ID.");
        return zoho.GetAsync(ZohoConnectionId(), $"{type}/{Uri.EscapeDataString(id)}", ct);
    }

    private string ZohoConnectionId() => contextAccessor.HttpContext?.User.FindFirstValue("zoho_connection_id")
        ?? throw new UnauthorizedAccessException("The MCP access token has no connected Zoho account.");

    private static bool IsZohoId(string? value) => !string.IsNullOrEmpty(value) && value.Length is >= 10 and <= 25 && value.All(char.IsAsciiDigit);
}

public sealed class ZohoAdapterClient(HttpClient http, IConfiguration configuration) : IZohoAdapterClient
{
    public Task<string> GetAsync(string connectionId, string path, CancellationToken ct) => SendAsync(connectionId, path, ct);

    public async Task SaveConnectionAsync(SaveZohoConnection connection, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "/connections")
        {
            Content = System.Net.Http.Json.JsonContent.Create(connection)
        };
        request.Headers.Add("X-Service-Key", configuration["ServiceAuth:ApiKey"] ?? "");
        using var response = await http.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode) throw new InvalidOperationException("Could not securely save the Zoho connection.");
    }

    public async Task DeleteConnectionAsync(string connectionId, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Delete, "/connections");
        request.Headers.Add("X-Service-Key", configuration["ServiceAuth:ApiKey"] ?? "");
        request.Headers.Add("X-Zoho-ConnectionId", connectionId);
        using var response = await http.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode) throw new InvalidOperationException("Could not securely remove the Zoho connection.");
    }

    private async Task<string> SendAsync(string connectionId, string path, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/" + path);
        request.Headers.Add("X-Service-Key", configuration["ServiceAuth:ApiKey"] ?? "");
        request.Headers.Add("X-Zoho-ConnectionId", connectionId);
        using var response = await http.SendAsync(request, ct);
        var content = await response.Content.ReadAsStringAsync(ct);
        if (!response.IsSuccessStatusCode) throw new InvalidOperationException($"Zoho adapter request failed with HTTP {(int)response.StatusCode}.");
        return content;
    }
}
