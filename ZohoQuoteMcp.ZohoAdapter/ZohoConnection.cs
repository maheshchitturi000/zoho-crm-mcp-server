public sealed class ZohoConnection
{
    public string ConnectionId { get; set; } = "";
    public string ZohoUserId { get; set; } = "";
    public string ZohoZuid { get; set; } = "";
    public string OrganizationId { get; set; } = "";
    public string ProtectedRefreshToken { get; set; } = "";
    public string ApiBaseUrl { get; set; } = "";
    public string AccountsBaseUrl { get; set; } = "";
    public DateTimeOffset ConnectedAt { get; set; }
}
