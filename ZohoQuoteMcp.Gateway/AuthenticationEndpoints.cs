using System.ComponentModel;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Primitives;
using ModelContextProtocol.Server;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using OpenIddict.Validation.AspNetCore;
using System.Text.Json.Serialization;
using static OpenIddict.Abstractions.OpenIddictConstants;


public static class AuthenticationEndpoints
{
    public static void Map(WebApplication app, WebApplicationBuilder builder, Uri issuer, string issuerBase, string resource)
    {
        app.MapGet("/health", () => Results.Ok(new { status = "ok" }));
        app.MapGet("/.well-known/oauth-protected-resource/mcp", () => Results.Json(new
        {
            resource,
            authorization_servers = new[] { issuer.ToString() },
            scopes_supported = new[] { "mcp:tools" },
            bearer_methods_supported = new[] { "header" }
        })).AllowAnonymous();
        app.MapGet("/.well-known/oauth-protected-resource", () => Results.Json(new
        {
            resource,
            authorization_servers = new[] { issuer.ToString() },
            scopes_supported = new[] { "mcp:tools" },
            bearer_methods_supported = new[] { "header" }
        })).AllowAnonymous();

        app.MapGet("/connect/zoho/account", async (HttpContext context, IAntiforgery antiforgery) =>
        {
            var auth = await context.AuthenticateAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            if (auth.Principal?.FindFirstValue(Claims.Subject) is not { } connectionId || !IsConnectionId(connectionId))
                return Results.Unauthorized();

            var tokens = antiforgery.GetAndStoreTokens(context);
            context.Response.Headers["Content-Security-Policy"] = $"default-src 'none'; form-action {issuerBase}; base-uri 'none'; frame-ancestors 'none'";
            context.Response.Headers["Referrer-Policy"] = "no-referrer";
            context.Response.Headers["X-Content-Type-Options"] = "nosniff";
            var html = "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>Zoho connection</title>" +
                "<body><main><h1>Zoho CRM connection</h1><p>Disconnecting removes this saved Zoho account connection. MCP clients using it will need to reconnect.</p><form method=\"post\" action=\"" +
                WebUtility.HtmlEncode(issuerBase + "/connect/zoho/account/disconnect") + "\"><input type=\"hidden\" name=\"__RequestVerificationToken\" value=\"" +
                WebUtility.HtmlEncode(tokens.RequestToken) + "\"><button type=\"submit\">Disconnect Zoho account</button></form></main></body></html>";
            return Results.Content(html, "text/html; charset=utf-8");
        }).AllowAnonymous().RequireRateLimiting("oauth");

        app.MapPost("/connect/zoho/account/disconnect", async (
            HttpContext context, IAntiforgery antiforgery, IZohoAdapterClient adapter, CancellationToken ct) =>
        {
            try { await antiforgery.ValidateRequestAsync(context); }
            catch (Microsoft.AspNetCore.Antiforgery.AntiforgeryValidationException) { return Results.BadRequest("The disconnect form expired. Reload and try again."); }

            var auth = await context.AuthenticateAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            if (auth.Principal?.FindFirstValue(Claims.Subject) is not { } connectionId || !IsConnectionId(connectionId))
                return Results.Unauthorized();

            await adapter.DeleteConnectionAsync(connectionId, ct);
            await context.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            return Results.Content("The Zoho account connection was removed. Reconnect from your MCP client to use it again.", "text/plain; charset=utf-8");
        }).AllowAnonymous().RequireRateLimiting("oauth");

        app.MapPost("/connect/register", async (HttpContext context, IOpenIddictApplicationManager applications, CancellationToken ct) =>
        {
            var logger = context.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("OAuthClientRegistration");
            DcrRequest? registration;
            try { registration = await context.Request.ReadFromJsonAsync<DcrRequest>(cancellationToken: ct); }
            catch (JsonException)
            {
                logger.LogWarning("Rejected OAuth client registration because its JSON metadata was invalid.");
                return Results.BadRequest(new { error = "invalid_client_metadata" });
            }
            if (registration is null)
            {
                logger.LogWarning("Rejected OAuth client registration because its metadata was missing.");
                return Results.BadRequest(new { error = "invalid_client_metadata" });
            }
            var rejectionReason = string.IsNullOrWhiteSpace(registration.ClientName) || registration.ClientName.Length > 120 ? "invalid client name" :
                registration.RedirectUris is null || registration.RedirectUris.Count is < 1 or > 10 ? "invalid redirect URI count" :
                registration.RedirectUris.Any(uri => !IsSafeRedirectUri(uri)) ? "unsafe redirect URI" :
                registration.TokenEndpointAuthMethod is not null && registration.TokenEndpointAuthMethod != "none" ? "unsupported token authentication method" :
                registration.GrantTypes is not null && registration.GrantTypes.Any(g => g is not ("authorization_code" or "refresh_token")) ? "unsupported grant type" :
                registration.ResponseTypes is not null && registration.ResponseTypes.Any(responseType => responseType != "code") ? "unsupported response type" :
                registration.ApplicationType is not null && registration.ApplicationType is not ("native" or "web") ? "unsupported application type" :
                registration.Scope is not null && registration.Scope.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                    .Any(scope => scope is not ("mcp:tools" or "offline_access")) ? "unsupported scope" :
                null;
            if (rejectionReason is not null)
            {
                logger.LogWarning("Rejected OAuth client registration: {Reason}.", rejectionReason);
                return Results.BadRequest(new { error = "invalid_client_metadata" });
            }
            var clientId = Convert.ToHexString(RandomNumberGenerator.GetBytes(20)).ToLowerInvariant();
            var descriptor = new OpenIddictApplicationDescriptor
            {
                ClientId = clientId,
                DisplayName = registration.ClientName.Trim(),
                ClientType = ClientTypes.Public,
                ConsentType = ConsentTypes.Implicit
            };
            foreach (var redirect in registration.RedirectUris!) descriptor.RedirectUris.Add(new Uri(redirect, UriKind.Absolute));
            descriptor.Permissions.Add(Permissions.Endpoints.Authorization);
            descriptor.Permissions.Add(Permissions.Endpoints.Token);
            descriptor.Permissions.Add(Permissions.GrantTypes.AuthorizationCode);
            descriptor.Permissions.Add(Permissions.GrantTypes.RefreshToken);
            descriptor.Permissions.Add(Permissions.ResponseTypes.Code);
            descriptor.Permissions.Add(Permissions.Prefixes.Scope + "mcp:tools");
            descriptor.AddResourcePermissions(resource);
            if (registration.Scope?.Split(' ', StringSplitOptions.RemoveEmptyEntries).Contains("offline_access", StringComparer.Ordinal) == true)
                descriptor.Permissions.Add(Permissions.Prefixes.Scope + "offline_access");
            descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);
            await applications.CreateAsync(descriptor, ct);
            return Results.Json(new
            {
                client_id = clientId,
                client_name = descriptor.DisplayName,
                redirect_uris = registration.RedirectUris,
                grant_types = new[] { "authorization_code", "refresh_token" },
                response_types = new[] { "code" },
                token_endpoint_auth_method = "none"
            }, statusCode: StatusCodes.Status201Created);
        }).AllowAnonymous().RequireRateLimiting("registration");

        app.MapMethods("/connect/authorize", ["GET", "POST"], async (
            HttpContext context, IDataProtectionProvider protection, AuthenticationDbContext database,
            IAntiforgery antiforgery, IOpenIddictApplicationManager applications, CancellationToken ct) =>
        {
            var request = Microsoft.AspNetCore.OpenIddictServerAspNetCoreHelpers.GetOpenIddictServerRequest(context);
            if (request is null) return Results.BadRequest(new { error = "invalid_request" });
            if (!HttpMethods.IsGet(context.Request.Method) && !HttpMethods.IsPost(context.Request.Method))
                return Results.BadRequest(new { error = "invalid_request" });
            if (!request.HasResource(resource))
                return Results.BadRequest(new { error = "invalid_target" });
            if (!request.HasScope("mcp:tools")) return Results.BadRequest(new { error = "invalid_scope" });
            var auth = await context.AuthenticateAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            if (auth.Principal is null)
            {
                if (!HttpMethods.IsGet(context.Request.Method)) return Results.BadRequest(new { error = "login_required" });
                var state = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
                var protectedUrl = protection.CreateProtector("MultiMcpConnectionPool.ZohoOAuthReturnUrl.v1").Protect(GetLocalPathAndQuery(context.Request));
                await PruneExpiredTransactionsAsync(database, ct);
                database.ZohoOAuthTransactions.Add(new ZohoOAuthTransaction
                {
                    Id = state,
                    Purpose = "zoho",
                    ProtectedReturnUrl = protectedUrl,
                    ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10)
                });
                await database.SaveChangesAsync(ct);
                return Results.Redirect(QueryHelpers.AddQueryString("/connect/zoho", "state", state));
            }

            if (HttpMethods.IsGet(context.Request.Method))
            {
                var client = await applications.FindByClientIdAsync(request.ClientId!, ct);
                if (client is null) return Results.BadRequest(new { error = "invalid_client" });
                if (!Uri.TryCreate(request.RedirectUri, UriKind.Absolute, out var callbackUri))
                    return Results.BadRequest(new { error = "invalid_request" });
                var clientName = WebUtility.HtmlEncode(await applications.GetDisplayNameAsync(client, ct) ?? "MCP client");
                var consentId = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
                var consentReturnUrl = protection.CreateProtector("MultiMcpConnectionPool.McpConsentRequest.v1").Protect(GetLocalPathAndQuery(context.Request));
                await PruneExpiredTransactionsAsync(database, ct);
                database.ZohoOAuthTransactions.Add(new ZohoOAuthTransaction
                {
                    Id = consentId,
                    Purpose = "consent",
                    ProtectedReturnUrl = consentReturnUrl,
                    ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10)
                });
                await database.SaveChangesAsync(ct);
                var tokens = antiforgery.GetAndStoreTokens(context);
                var form = new StringBuilder();
                form.Append("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>Approve MCP access</title>");
                form.Append("<body><main><h1>Approve MCP access</h1><p><strong>").Append(clientName).Append("</strong> wants to use your connected Zoho CRM account through Multi MCP Connection Pool.</p>");
                form.Append("<p>It can search and view products, accounts, and quotes in Zoho CRM. It cannot create or edit CRM records.</p><form method=\"post\" action=\"")
                    .Append(WebUtility.HtmlEncode(issuerBase + "/connect/authorize"))
                    .Append("\">");
                foreach (var pair in context.Request.Query)
                    foreach (var value in pair.Value)
                        form.Append("<input type=\"hidden\" name=\"").Append(WebUtility.HtmlEncode(pair.Key)).Append("\" value=\"").Append(WebUtility.HtmlEncode(value)).Append("\">");
                form.Append("<input type=\"hidden\" name=\"consent_transaction\" value=\"").Append(consentId).Append("\">");
                form.Append("<input type=\"hidden\" name=\"__RequestVerificationToken\" value=\"").Append(WebUtility.HtmlEncode(tokens.RequestToken)).Append("\">");
                form.Append("<button type=\"submit\" name=\"consent\" value=\"approve\">Approve</button> <button type=\"submit\" name=\"consent\" value=\"deny\">Cancel</button></form></main></body></html>");
                // Browsers may apply form-action to the POST redirect as well as the
                // form's initial action. Allow the already-validated OAuth callback
                // origin so the browser can return to the MCP client after consent.
                var callbackOrigin = callbackUri.GetLeftPart(UriPartial.Authority);
                context.Response.Headers["Content-Security-Policy"] = $"default-src 'none'; form-action {issuerBase} {callbackOrigin}; base-uri 'none'; frame-ancestors 'none'";
                context.Response.Headers["Referrer-Policy"] = "no-referrer";
                context.Response.Headers["X-Content-Type-Options"] = "nosniff";
                return Results.Content(form.ToString(), "text/html; charset=utf-8");
            }

            try { await antiforgery.ValidateRequestAsync(context); }
            catch (Microsoft.AspNetCore.Antiforgery.AntiforgeryValidationException)
            {
                return Results.BadRequest("Consent form expired. Reconnect from your MCP client and try again.");
            }
            var formData = context.Request.HasFormContentType ? await context.Request.ReadFormAsync(ct) : null;
            var consentIdFromForm = formData?["consent_transaction"].ToString();
            if (!IsOAuthState(consentIdFromForm)) return Results.BadRequest("Consent form expired. Reconnect from your MCP client and try again.");
            var consentTransaction = await database.ZohoOAuthTransactions.SingleOrDefaultAsync(item => item.Id == consentIdFromForm, ct);
            if (consentTransaction is null || consentTransaction.Purpose != "consent")
                return Results.BadRequest("Consent form expired or already used. Reconnect from your MCP client and try again.");
            database.ZohoOAuthTransactions.Remove(consentTransaction);
            await database.SaveChangesAsync(ct);
            if (consentTransaction.ExpiresAt < DateTimeOffset.UtcNow) return Results.BadRequest("Consent form expired. Reconnect from your MCP client and try again.");
            string originalAuthorizationUrl;
            try
            {
                originalAuthorizationUrl = protection.CreateProtector("MultiMcpConnectionPool.McpConsentRequest.v1").Unprotect(consentTransaction.ProtectedReturnUrl);
            }
            catch (CryptographicException) { return Results.BadRequest("Consent form is invalid. Reconnect from your MCP client and try again."); }
            if (!IsLocalReturnUrl(originalAuthorizationUrl) || !AreAuthorizationParametersEqual(originalAuthorizationUrl, formData!))
                return Results.BadRequest("Authorization request changed after consent was displayed.");
            var consent = formData?["consent"].ToString() ?? "";
            if (consent != "approve") return Results.Content("MCP access was not approved. Return to your MCP client to try again.", "text/plain", statusCode: 403);

            var subject = auth.Principal.FindFirstValue(Claims.Subject);
            if (string.IsNullOrWhiteSpace(subject)) return Results.Unauthorized();
            var identity = new ClaimsIdentity(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme, Claims.Name, Claims.Role);
            identity.AddClaim(new Claim(Claims.Subject, subject));
            identity.AddClaim(new Claim("zoho_connection_id", subject));
            var principal = new ClaimsPrincipal(identity);
            principal.SetScopes(request.GetScopes().Where(scope => scope is "mcp:tools" or "offline_access"));
            principal.SetResources(resource);
            principal.SetDestinations(claim => claim.Type is Claims.Subject or "zoho_connection_id" ? [Destinations.AccessToken] : []);
            return Results.SignIn(principal, authenticationScheme: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        }).AllowAnonymous().RequireRateLimiting("oauth");

        app.MapGet("/connect/zoho", (string state, IZohoOAuthClient zohoOAuth) =>
{
    if (string.IsNullOrWhiteSpace(state) || state.Length > 4096) return Results.BadRequest();
    return Results.Redirect(zohoOAuth.CreateAuthorizationUrl(state));
}).AllowAnonymous().RequireRateLimiting("oauth");

app.MapGet("/connect/zoho/callback", async (
    string? code, string? state, string? error, [Microsoft.AspNetCore.Mvc.FromQuery(Name = "accounts-server")] string? accountsServer,
    HttpContext context, IDataProtectionProvider protection, AuthenticationDbContext database,
    IZohoOAuthClient zohoOAuth, IZohoAdapterClient adapter, CancellationToken ct) =>
{
    if (!IsOAuthState(state)) return Results.BadRequest("Invalid OAuth state.");
    string returnUrl;
    try
    {
        var transaction = await database.ZohoOAuthTransactions.SingleOrDefaultAsync(item => item.Id == state, ct);
        if (transaction is null || transaction.Purpose != "zoho") return Results.BadRequest("OAuth state expired or already used. Retry the MCP connection.");
        database.ZohoOAuthTransactions.Remove(transaction);
        await database.SaveChangesAsync(ct);
        if (transaction.ExpiresAt < DateTimeOffset.UtcNow) return Results.BadRequest("OAuth state expired. Retry the MCP connection.");
        returnUrl = protection.CreateProtector("MultiMcpConnectionPool.ZohoOAuthReturnUrl.v1").Unprotect(transaction.ProtectedReturnUrl);
    }
    catch (CryptographicException) { return Results.BadRequest("OAuth state expired or invalid. Retry the MCP connection."); }
    if (!IsLocalReturnUrl(returnUrl)) return Results.BadRequest("Invalid OAuth return URL.");
    if (!string.IsNullOrWhiteSpace(error)) return Results.Content("Zoho access was declined. Return to your MCP client and reconnect to try again.", "text/plain", statusCode: 403);
    if (string.IsNullOrWhiteSpace(code) || code.Length > 2048) return Results.BadRequest("Zoho did not return an authorization code.");

    ZohoOAuthGrant grant;
    try { grant = await zohoOAuth.ExchangeAuthorizationCodeAsync(code, accountsServer, ct); }
    catch (ZohoOAuthException exception) { return Results.Content(exception.Message, "text/plain", statusCode: 502); }

    var connectionId = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
        new Uri(grant.ApiBaseUrl).Host.ToLowerInvariant() + "|" + grant.OrganizationId + "|" + grant.ZohoZuid))).ToLowerInvariant();
    await adapter.SaveConnectionAsync(new SaveZohoConnection(connectionId, grant.ZohoUserId, grant.ZohoZuid,
        grant.OrganizationId, grant.RefreshToken, grant.ApiBaseUrl, grant.AccountsBaseUrl), ct);
    var claims = new List<Claim>
    {
        new(Claims.Subject, connectionId),
        new("zoho_connection_id", connectionId),
        new(Claims.Name, "Zoho CRM user")
    };
    var cookieIdentity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
    await context.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, new ClaimsPrincipal(cookieIdentity), new AuthenticationProperties
    {
        IsPersistent = false,
        AllowRefresh = true,
        ExpiresUtc = DateTimeOffset.UtcNow.AddMinutes(10)
    });
    return Results.LocalRedirect(returnUrl);
}).AllowAnonymous().RequireRateLimiting("oauth");

        var mcp = app.MapMcp("/mcp").RequireAuthorization("McpTools");
        mcp.RequireRateLimiting("mcp");


    }

    public static string RequiredSetting(IConfiguration configuration, string key) =>
        !string.IsNullOrWhiteSpace(configuration[key]) ? configuration[key]! : throw new InvalidOperationException($"Missing configuration: {key}");

    private static async Task<int> PruneExpiredTransactionsAsync(AuthenticationDbContext database, CancellationToken ct)
    {
        // SQLite cannot translate DateTimeOffset comparisons. OAuth transactions are
        // short-lived, so compare their expiry values in .NET and persist the removals.
        var transactions = await database.ZohoOAuthTransactions.ToListAsync(ct);
        var now = DateTimeOffset.UtcNow;
        var expired = transactions.Where(item => item.ExpiresAt < now).ToList();

        if (expired.Count == 0) return 0;

        database.ZohoOAuthTransactions.RemoveRange(expired);
        await database.SaveChangesAsync(ct);
        return expired.Count;
    }

    static bool IsZohoId(string? value) => !string.IsNullOrEmpty(value) && value.Length is >= 10 and <= 25 && value.All(char.IsAsciiDigit);

    static bool IsSafeRedirectUri(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.UserInfo.Length > 0 || uri.Fragment.Length > 0) return false;
        if (uri.Scheme == Uri.UriSchemeHttps) return true;
        if (uri.Scheme != Uri.UriSchemeHttp) return false;
        if (uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase)) return true;
        return System.Net.IPAddress.TryParse(uri.Host, out var address) && System.Net.IPAddress.IsLoopback(address);
    }

    static bool IsLocalReturnUrl(string value) => value.StartsWith('/') && !value.StartsWith("//", StringComparison.Ordinal) && !value.StartsWith("/\\", StringComparison.Ordinal) && !value.Contains('\\');
    static string GetLocalPathAndQuery(HttpRequest request) => request.PathBase.ToUriComponent() + request.Path.ToUriComponent() + request.QueryString.ToUriComponent();

    static bool IsOAuthState(string? value) => !string.IsNullOrWhiteSpace(value) && value.Length == 43 &&
        value.All(character => char.IsAsciiLetterOrDigit(character) && character <= 127 || character is '-' or '_');

    static bool IsConnectionId(string? value) => !string.IsNullOrEmpty(value) && value.Length == 64 && value.All(Uri.IsHexDigit);

    static bool AreAuthorizationParametersEqual(string originalUrl, IFormCollection submitted)
    {
        var separator = originalUrl.IndexOf('?');
        var path = separator >= 0 ? originalUrl[..separator] : originalUrl;
        if (!path.Equals("/connect/authorize", StringComparison.Ordinal)) return false;
        var expected = QueryHelpers.ParseQuery(separator >= 0 ? originalUrl[(separator + 1)..] : "");
        var ignored = new HashSet<string>(["consent", "consent_transaction", "__RequestVerificationToken"], StringComparer.OrdinalIgnoreCase);
        foreach (var pair in expected)
        {
            if (!submitted.TryGetValue(pair.Key, out var actual) || !pair.Value.SequenceEqual(actual, StringComparer.Ordinal)) return false;
        }
        return submitted.Keys.All(key => expected.ContainsKey(key) || ignored.Contains(key));
    }

    static string NormalizeAccountsUrl(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps ||
            !new[] { "accounts.zoho.com", "accounts.zoho.eu", "accounts.zoho.in", "accounts.zoho.com.au", "accounts.zoho.com.cn", "accounts.zoho.jp", "accounts.zoho.sa", "accounts.zohocloud.ca" }.Contains(uri.Host, StringComparer.OrdinalIgnoreCase))
            throw new InvalidOperationException("Zoho accounts server is not an allowed Zoho data center.");
        return uri.GetLeftPart(UriPartial.Authority);
    }

    static bool IsAllowedApiDomain(string? value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps) return false;
        return new[] { "zohoapis.com", "zohoapis.eu", "zohoapis.in", "zohoapis.com.au", "zohoapis.com.cn", "zohoapis.jp", "zohoapis.sa", "zohocloud.ca" }
            .Any(suffix => uri.Host.Equals(suffix, StringComparison.OrdinalIgnoreCase) || uri.Host.EndsWith("." + suffix, StringComparison.OrdinalIgnoreCase));
    }

    public sealed record DcrRequest(
        [property: JsonPropertyName("client_name")] string ClientName,
        [property: JsonPropertyName("redirect_uris")] List<string> RedirectUris,
        [property: JsonPropertyName("token_endpoint_auth_method")] string? TokenEndpointAuthMethod,
        [property: JsonPropertyName("grant_types")] List<string>? GrantTypes,
        [property: JsonPropertyName("response_types")] List<string>? ResponseTypes,
        [property: JsonPropertyName("application_type")] string? ApplicationType,
        [property: JsonPropertyName("scope")] string? Scope);

}
