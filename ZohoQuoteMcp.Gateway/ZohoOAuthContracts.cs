public sealed record ZohoOAuthGrant(
    string ZohoUserId,
    string ZohoZuid,
    string OrganizationId,
    string RefreshToken,
    string ApiBaseUrl,
    string AccountsBaseUrl);

public interface IZohoOAuthClient
{
    string CreateAuthorizationUrl(string state);
    Task<ZohoOAuthGrant> ExchangeAuthorizationCodeAsync(string code, string? accountsServer, CancellationToken ct);
}

public sealed class ZohoOAuthException(string message) : Exception(message);
