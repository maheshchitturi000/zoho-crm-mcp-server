using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;

public sealed class ZohoOAuthClient(HttpClient http, IConfiguration configuration) : IZohoOAuthClient
{
    private static readonly string[] AccountsDomains =
    ["accounts.zoho.com", "accounts.zoho.eu", "accounts.zoho.in", "accounts.zoho.com.au", "accounts.zoho.com.cn", "accounts.zoho.jp", "accounts.zoho.sa", "accounts.zohocloud.ca"];
    private static readonly string[] ApiDomains =
    ["zohoapis.com", "zohoapis.eu", "zohoapis.in", "zohoapis.com.au", "zohoapis.com.cn", "zohoapis.jp", "zohoapis.sa", "zohocloud.ca"];

    public string CreateAuthorizationUrl(string state)
    {
        if (string.IsNullOrWhiteSpace(state) || state.Length > 4096) throw new ArgumentException("OAuth state is invalid.", nameof(state));
        var accounts = NormalizeAccountsUrl(configuration["Zoho:AccountsBaseUrl"] ?? "https://accounts.zoho.com");
        var query = new Dictionary<string, string?>
        {
            ["client_id"] = Required("Zoho:ClientId"),
            ["response_type"] = "code",
            ["scope"] = "ZohoCRM.modules.products.READ,ZohoCRM.modules.accounts.READ,ZohoCRM.modules.quotes.READ,ZohoCRM.users.READ,ZohoCRM.org.READ",
            ["redirect_uri"] = Required("Zoho:RedirectUri"),
            ["access_type"] = "offline",
            ["prompt"] = "consent",
            ["state"] = state
        };
        return QueryHelpers.AddQueryString(accounts + "/oauth/v2/auth", query);
    }

    public async Task<ZohoOAuthGrant> ExchangeAuthorizationCodeAsync(string code, string? accountsServer, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(code) || code.Length > 2048)
            throw new ZohoOAuthException("Zoho did not return a valid authorization code.");
        var accountsUrl = NormalizeAccountsUrl(accountsServer ?? configuration["Zoho:AccountsBaseUrl"] ?? "https://accounts.zoho.com");
        using var tokenResponse = await http.PostAsync(accountsUrl + "/oauth/v2/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = Required("Zoho:ClientId"),
            ["client_secret"] = Required("Zoho:ClientSecret"),
            ["redirect_uri"] = Required("Zoho:RedirectUri"),
            ["code"] = code
        }), ct);
        if (!tokenResponse.IsSuccessStatusCode)
            throw new ZohoOAuthException("Zoho token exchange failed. Check the configured Zoho data center and callback URL.");

        JsonDocument tokenDocument;
        try { tokenDocument = await JsonDocument.ParseAsync(await tokenResponse.Content.ReadAsStreamAsync(ct), cancellationToken: ct); }
        catch (JsonException) { throw new ZohoOAuthException("Zoho returned an invalid token response."); }
        using (tokenDocument)
        {
            var root = tokenDocument.RootElement;
            var accessToken = StringProperty(root, "access_token");
            var refreshToken = StringProperty(root, "refresh_token");
            var apiDomain = StringProperty(root, "api_domain");
            if (accessToken is null || refreshToken is null || !IsAllowedApiDomain(apiDomain))
                throw new ZohoOAuthException("Zoho returned incomplete connection details. Revoke the grant and reconnect.");

            var user = await GetJsonAsync(new Uri(new Uri(apiDomain!), "/crm/v8/users?type=CurrentUser"), accessToken, ct);
            if (!user.TryGetProperty("users", out var users) || users.GetArrayLength() == 0)
                throw new ZohoOAuthException("Could not verify the Zoho CRM user for this connection.");
            var zohoUserId = StringProperty(users[0], "id");
            var zohoZuid = StringProperty(users[0], "zuid");
            if (zohoUserId is null || zohoZuid is null)
                throw new ZohoOAuthException("Zoho did not return a CRM user ID for this account.");

            var organization = await GetJsonAsync(new Uri(new Uri(apiDomain!), "/crm/v8/org"), accessToken, ct);
            if (!organization.TryGetProperty("org", out var organizations) || organizations.GetArrayLength() == 0)
                throw new ZohoOAuthException("Could not verify the Zoho organization for this connection.");
            var organizationId = StringProperty(organizations[0], "id");
            if (organizationId is null || !IsZohoId(zohoUserId) || !IsZohoId(zohoZuid) || !IsZohoId(organizationId))
                throw new ZohoOAuthException("Zoho returned invalid identity details for this connection.");

            return new ZohoOAuthGrant(zohoUserId, zohoZuid, organizationId, refreshToken,
                new Uri(apiDomain!).GetLeftPart(UriPartial.Authority), accountsUrl);
        }
    }

    private async Task<JsonElement> GetJsonAsync(Uri uri, string accessToken, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        request.Headers.Authorization = new AuthenticationHeaderValue("Zoho-oauthtoken", accessToken);
        using var response = await http.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode)
            throw new ZohoOAuthException("Could not verify Zoho account details for this connection.");
        using var document = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(ct), cancellationToken: ct);
        return document.RootElement.Clone();
    }

    private string Required(string key) => !string.IsNullOrWhiteSpace(configuration[key])
        ? configuration[key]!
        : throw new InvalidOperationException($"Required configuration {key} is missing.");

    private static string? StringProperty(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static bool IsZohoId(string? value) => !string.IsNullOrEmpty(value) && value.Length is >= 10 and <= 25 && value.All(char.IsAsciiDigit);

    private static string NormalizeAccountsUrl(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps || !AccountsDomains.Contains(uri.Host, StringComparer.OrdinalIgnoreCase))
            throw new InvalidOperationException("Zoho accounts server is not an allowed Zoho data center.");
        return uri.GetLeftPart(UriPartial.Authority);
    }

    private static bool IsAllowedApiDomain(string? value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps) return false;
        return ApiDomains.Any(suffix => uri.Host.Equals(suffix, StringComparison.OrdinalIgnoreCase) || uri.Host.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase));
    }
}
