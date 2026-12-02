using System.Net.Http.Headers;
using System.Text.Json;

public sealed class ZohoCrmClient(
    HttpClient http,
    IZohoConnectionRepository connections,
    IZohoAccessTokenProvider tokens) : IZohoCrmClient
{
    public async Task<IReadOnlyList<SearchRecord>> SearchAsync(
        string connectionId, ZohoCrmModule module, string name, CancellationToken ct)
    {
        var connection = await GetConnectionAsync(connectionId, ct);
        var accessToken = await tokens.GetAccessTokenAsync(connection, ct);
        var (moduleName, searchField, fields) = module switch
        {
            ZohoCrmModule.Products => ("Products", "Product_Name", "id,Product_Name,Unit_Price"),
            ZohoCrmModule.Accounts => ("Accounts", "Account_Name", "id,Account_Name"),
            ZohoCrmModule.Quotes => ("Quotes", "Subject", "id,Subject,Quote_Number,Grand_Total,Quote_Stage,Valid_Till"),
            _ => throw new ArgumentOutOfRangeException(nameof(module))
        };
        var criteria = $"({searchField}:starts_with:{name})";
        var path = $"/crm/v8/{moduleName}/search?criteria={Uri.EscapeDataString(criteria)}&fields={fields}";
        var payload = await SendCrmGetAsync(connection.ApiBaseUrl, accessToken, path, ct);
        // Zoho CRM can return 204 with no body when a search has no currently indexed matches.
        if (string.IsNullOrWhiteSpace(payload)) return [];
        using var document = JsonDocument.Parse(payload);
        if (!document.RootElement.TryGetProperty("data", out var records)) return [];
        return records.EnumerateArray().Select(row => new SearchRecord(
            row.GetProperty("id").GetString() ?? "",
            row.TryGetProperty(searchField, out var label) ? label.GetString() ?? "" : "",
            row.TryGetProperty("Unit_Price", out var price) && price.TryGetDecimal(out var parsedPrice) ? parsedPrice : null,
            row.TryGetProperty("Quote_Number", out var number) ? number.ToString() : null,
            row.TryGetProperty("Grand_Total", out var total) && total.TryGetDecimal(out var parsedTotal) ? parsedTotal : null,
            row.TryGetProperty("Quote_Stage", out var status) ? status.GetString() : null,
            row.TryGetProperty("Valid_Till", out var validTill) ? validTill.GetString() : null)).ToArray();
    }

    public async Task<JsonElement> GetRecordAsync(
        string connectionId, ZohoCrmModule module, string id, CancellationToken ct)
    {
        var connection = await GetConnectionAsync(connectionId, ct);
        var accessToken = await tokens.GetAccessTokenAsync(connection, ct);
        var moduleName = module switch
        {
            ZohoCrmModule.Products => "Products",
            ZohoCrmModule.Accounts => "Accounts",
            ZohoCrmModule.Quotes => "Quotes",
            _ => throw new ArgumentOutOfRangeException(nameof(module))
        };
        var fields = module switch
        {
            ZohoCrmModule.Products => "id,Product_Name,Unit_Price",
            ZohoCrmModule.Accounts => "id,Account_Name",
            ZohoCrmModule.Quotes => "id,Subject,Quote_Number,Grand_Total,Quote_Stage,Valid_Till",
            _ => throw new ArgumentOutOfRangeException(nameof(module))
        };
        var payload = await SendCrmGetAsync(
            connection.ApiBaseUrl, accessToken,
            $"/crm/v8/{moduleName}/{Uri.EscapeDataString(id)}?fields={Uri.EscapeDataString(fields)}", ct);
        if (string.IsNullOrWhiteSpace(payload))
            throw new KeyNotFoundException("Zoho CRM returned no content for this record.");
        using var document = JsonDocument.Parse(payload);
        return document.RootElement.TryGetProperty("data", out var data) && data.GetArrayLength() > 0
            ? data[0].Clone()
            : throw new KeyNotFoundException("Zoho CRM record was not found.");
    }

    private async Task<ZohoConnection> GetConnectionAsync(string connectionId, CancellationToken ct) =>
        await connections.GetByIdAsync(connectionId, ct)
        ?? throw new UnauthorizedAccessException("No Zoho account is connected for this MCP user.");

    private async Task<string> SendCrmGetAsync(string apiBaseUrl, string accessToken, string path, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(new Uri(apiBaseUrl), path));
        request.Headers.Authorization = new AuthenticationHeaderValue("Zoho-oauthtoken", accessToken);
        using var response = await http.SendAsync(request, ct);
        var payload = await response.Content.ReadAsStringAsync(ct);
        var contentType = response.Content.Headers.ContentType?.MediaType ?? "not provided";
        if (!response.IsSuccessStatusCode)
            throw new HttpRequestException(
                $"Zoho CRM returned HTTP {(int)response.StatusCode} ({response.StatusCode}); content-type: {contentType}; response body length: {payload.Length} characters.",
                null,
                response.StatusCode);

        // A 204 response is successful and intentionally has no JSON body.
        if (response.StatusCode == System.Net.HttpStatusCode.NoContent) return string.Empty;

        if (string.IsNullOrWhiteSpace(payload))
            throw new InvalidDataException(
                $"Zoho CRM returned HTTP {(int)response.StatusCode} ({response.StatusCode}) with an empty response body; content-type: {contentType}.");

        try
        {
            using var _ = JsonDocument.Parse(payload);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException(
                $"Zoho CRM returned HTTP {(int)response.StatusCode} ({response.StatusCode}) with a non-JSON response; content-type: {contentType}; response body length: {payload.Length} characters.",
                ex);
        }

        return payload;
    }
}
