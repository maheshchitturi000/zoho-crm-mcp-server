using Microsoft.AspNetCore.DataProtection;

public static class ZohoAdapterEndpoints
{
    public static void Map(WebApplication app)
    {
        app.MapGet("/health", () => Results.Ok(new { status = "ok" }));
        app.MapPost("/connections", async (SaveZohoConnection connection, IZohoConnectionRepository repository, IDataProtectionProvider protection, CancellationToken ct) =>
        {
            if (!IsConnectionId(connection.ConnectionId) || !IsZohoId(connection.ZohoUserId) || !IsZohoId(connection.ZohoZuid) || !IsZohoId(connection.OrganizationId) ||
                string.IsNullOrWhiteSpace(connection.RefreshToken) || connection.RefreshToken.Length > 4096 ||
                !IsAllowedApiDomain(connection.ApiBaseUrl) || !IsAllowedAccountsDomain(connection.AccountsBaseUrl))
                return Results.ValidationProblem(new Dictionary<string, string[]> { ["connection"] = ["Zoho connection details are invalid."] });
            var entity = new ZohoConnection
            {
                ConnectionId = connection.ConnectionId,
                ZohoUserId = connection.ZohoUserId,
                ZohoZuid = connection.ZohoZuid,
                OrganizationId = connection.OrganizationId,
                ProtectedRefreshToken = protection.CreateProtector("ZohoConnection.RefreshToken.v1").Protect(connection.RefreshToken),
                ApiBaseUrl = new Uri(connection.ApiBaseUrl).GetLeftPart(UriPartial.Authority),
                AccountsBaseUrl = new Uri(connection.AccountsBaseUrl).GetLeftPart(UriPartial.Authority),
                ConnectedAt = DateTimeOffset.UtcNow
            };
            await repository.SaveAsync(entity, ct);
            return Results.NoContent();
        });
        app.MapDelete("/connections", async (HttpContext context, IZohoConnectionRepository repository, CancellationToken ct) =>
        {
            var connectionId = GetConnectionId(context);
            await repository.DeleteAsync(connectionId, ct);
            return Results.NoContent();
        });
        app.MapGet("/products", async (string name, HttpContext context, IZohoCrmClient zoho, CancellationToken ct) =>
        {
            if (!ValidName(name)) return Results.ValidationProblem(new Dictionary<string, string[]> { ["name"] = ["Name must be 1-100 characters."] });
            return Results.Ok(await zoho.SearchAsync(GetConnectionId(context), ZohoCrmModule.Products, name, ct));
        });
        app.MapGet("/accounts", async (string name, HttpContext context, IZohoCrmClient zoho, CancellationToken ct) =>
        {
            if (!ValidName(name)) return Results.ValidationProblem(new Dictionary<string, string[]> { ["name"] = ["Name must be 1-100 characters."] });
            return Results.Ok(await zoho.SearchAsync(GetConnectionId(context), ZohoCrmModule.Accounts, name, ct));
        });
        app.MapGet("/quotes", async (string name, HttpContext context, IZohoCrmClient zoho, CancellationToken ct) =>
        {
            if (!ValidName(name)) return Results.ValidationProblem(new Dictionary<string, string[]> { ["name"] = ["Name must be 1-100 characters."] });
            return Results.Ok(await zoho.SearchAsync(GetConnectionId(context), ZohoCrmModule.Quotes, name, ct));
        });
        app.MapGet("/products/{id}", async (string id, HttpContext context, IZohoCrmClient zoho, CancellationToken ct) => await GetRecord(ZohoCrmModule.Products, id, context, zoho, ct));
        app.MapGet("/accounts/{id}", async (string id, HttpContext context, IZohoCrmClient zoho, CancellationToken ct) => await GetRecord(ZohoCrmModule.Accounts, id, context, zoho, ct));
        app.MapGet("/quotes/{id}", async (string id, HttpContext context, IZohoCrmClient zoho, CancellationToken ct) => await GetRecord(ZohoCrmModule.Quotes, id, context, zoho, ct));
    }

    static bool ValidName(string value) => !string.IsNullOrWhiteSpace(value) && value.Length <= 100 && !value.Any(char.IsControl);
    static async Task<IResult> GetRecord(ZohoCrmModule module, string id, HttpContext context, IZohoCrmClient zoho, CancellationToken ct)
    {
        if (!IsZohoId(id)) return Results.ValidationProblem(new Dictionary<string, string[]> { ["id"] = ["ID must be a numeric Zoho CRM record ID."] });
        return Results.Ok(await zoho.GetRecordAsync(GetConnectionId(context), module, id, ct));
    }
    static string GetConnectionId(HttpContext context)
    {
        var connectionId = context.Request.Headers["X-Zoho-ConnectionId"].ToString();
        if (!IsConnectionId(connectionId)) throw new UnauthorizedAccessException("Connected Zoho account is missing.");
        return connectionId;
    }
    static bool IsZohoId(string? value) => !string.IsNullOrEmpty(value) && value.Length is >= 10 and <= 25 && value.All(char.IsAsciiDigit);
    static bool IsConnectionId(string? value) => !string.IsNullOrEmpty(value) && value.Length == 64 && value.All(Uri.IsHexDigit);
    static bool IsAllowedApiDomain(string? value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps) return false;
        return new[] { "zohoapis.com", "zohoapis.eu", "zohoapis.in", "zohoapis.com.au", "zohoapis.com.cn", "zohoapis.jp", "zohoapis.sa", "zohocloud.ca" }
            .Any(suffix => uri.Host.Equals(suffix, StringComparison.OrdinalIgnoreCase) || uri.Host.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase));
    }
    static bool IsAllowedAccountsDomain(string? value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps) return false;
        return new[] { "accounts.zoho.com", "accounts.zoho.eu", "accounts.zoho.in", "accounts.zoho.com.au", "accounts.zoho.com.cn", "accounts.zoho.jp", "accounts.zoho.sa", "accounts.zohocloud.ca" }
            .Contains(uri.Host, StringComparer.OrdinalIgnoreCase);
    }
}
