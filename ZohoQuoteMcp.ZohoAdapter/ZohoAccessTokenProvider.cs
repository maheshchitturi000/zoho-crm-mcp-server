using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;

public sealed class ZohoAccessTokenProvider(
    HttpClient http,
    IConfiguration configuration,
    IDataProtectionProvider protection) : IZohoAccessTokenProvider
{
    public async Task<string> GetAccessTokenAsync(ZohoConnection connection, CancellationToken ct)
    {
        var refreshToken = protection.CreateProtector("ZohoConnection.RefreshToken.v1").Unprotect(connection.ProtectedRefreshToken);
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(new Uri(connection.AccountsBaseUrl), "/oauth/v2/token"))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token",
                ["client_id"] = Required("Zoho:ClientId"),
                ["client_secret"] = Required("Zoho:ClientSecret"),
                ["refresh_token"] = refreshToken
            })
        };
        using var response = await http.SendAsync(request, ct);
        var responseBody = await response.Content.ReadAsStringAsync(ct);
        if (!response.IsSuccessStatusCode)
        {
            var errorCode = TryGetOAuthError(responseBody);
            var detail = errorCode is null ? "Zoho did not return a recognizable OAuth error code." : $"Zoho error: {errorCode}.";
            throw new HttpRequestException($"Zoho OAuth refresh failed with HTTP {(int)response.StatusCode}. {detail}", null, response.StatusCode);
        }
        using var document = JsonDocument.Parse(responseBody);
        if (!document.RootElement.TryGetProperty("access_token", out var token) || string.IsNullOrWhiteSpace(token.GetString()))
            throw new InvalidOperationException("Zoho OAuth response did not contain an access token.");
        return token.GetString()!;
    }

    private string Required(string key) => !string.IsNullOrWhiteSpace(configuration[key])
        ? configuration[key]!
        : throw new InvalidOperationException($"Required configuration {key} is missing.");

    private static string? TryGetOAuthError(string responseBody)
    {
        try
        {
            using var document = JsonDocument.Parse(responseBody);
            return document.RootElement.TryGetProperty("error", out var error) && error.ValueKind == JsonValueKind.String
                ? error.GetString()
                : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
