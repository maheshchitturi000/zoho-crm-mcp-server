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
using System.Threading.RateLimiting;

var builder = WebApplication.CreateBuilder(args);
var issuerText = AuthenticationEndpoints.RequiredSetting(builder.Configuration, "OAuth:Issuer").TrimEnd('/');
var issuer = new Uri(issuerText, UriKind.Absolute);
var issuerBase = issuer.GetLeftPart(UriPartial.Authority);
if (issuer.Scheme != Uri.UriSchemeHttps && !builder.Environment.IsDevelopment())
    throw new InvalidOperationException("OAuth:Issuer must use HTTPS outside Development.");
if (issuer.AbsolutePath != "/" || !string.IsNullOrEmpty(issuer.Query) || !string.IsNullOrEmpty(issuer.Fragment))
    throw new InvalidOperationException("OAuth:Issuer must be a root origin with no path, query, or fragment.");
var resource = AuthenticationEndpoints.RequiredSetting(builder.Configuration, "Mcp:ResourceUrl");
if (!Uri.TryCreate(resource, UriKind.Absolute, out var resourceUri) || resourceUri.Scheme != Uri.UriSchemeHttps && !builder.Environment.IsDevelopment())
    throw new InvalidOperationException("Mcp:ResourceUrl must be an absolute HTTPS URL outside Development.");
X509Certificate2? oauthCertificate = null;

var oauthCertificatePath =
    builder.Configuration["OAuth:CertificatePath"];

var oauthCertificatePassword =
    builder.Configuration["OAuth:CertificatePassword"];

var oauthCertificateBase64 =
    builder.Configuration["OAuth:CertificateBase64"];

// Re-create PFX file from Base64 environment variable
if (!string.IsNullOrWhiteSpace(oauthCertificateBase64))
{
    if (string.IsNullOrWhiteSpace(oauthCertificatePath))
        throw new InvalidOperationException(
            "OAuth:CertificatePath is required.");

    var certificateBytes =
        Convert.FromBase64String(oauthCertificateBase64);

    var directory = Path.GetDirectoryName(oauthCertificatePath);

    if (!string.IsNullOrWhiteSpace(directory))
        Directory.CreateDirectory(directory);

    File.WriteAllBytes(oauthCertificatePath, certificateBytes);
}

// Load certificate
if (!string.IsNullOrWhiteSpace(oauthCertificatePath))
{
    if (string.IsNullOrWhiteSpace(oauthCertificatePassword))
        throw new InvalidOperationException(
            "OAuth:CertificatePassword is required.");

    if (!File.Exists(oauthCertificatePath))
        throw new FileNotFoundException(
            "OAuth certificate file not found.",
            oauthCertificatePath);

    oauthCertificate =
        X509CertificateLoader.LoadPkcs12FromFile(
            oauthCertificatePath,
            oauthCertificatePassword,
            X509KeyStorageFlags.EphemeralKeySet);
}
else if (!builder.Environment.IsDevelopment())
{
    throw new InvalidOperationException(
        "Production requires OAuth:CertificatePath and OAuth:CertificatePassword.");
}

builder.Services.AddHttpContextAccessor();
builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost;
    options.ForwardLimit = 1;
    foreach (var value in builder.Configuration.GetSection("ForwardedHeaders:KnownProxies").Get<string[]>() ?? [])
    {
        if (System.Net.IPAddress.TryParse(value, out var address)) options.KnownProxies.Add(address);
    }
});
builder.Services.AddHttpClient<IZohoAdapterClient, ZohoAdapterClient>(client =>
{
    client.BaseAddress = new Uri(builder.Configuration["ZohoAdapter:BaseUrl"] ?? "http://localhost:5081");
    client.Timeout = TimeSpan.FromSeconds(30);
});
builder.Services.AddHttpClient<IZohoOAuthClient, ZohoOAuthClient>(client => client.Timeout = TimeSpan.FromSeconds(20));
builder.Services.AddDbContext<AuthenticationDbContext>(options =>
{
    options.UseSqlite(builder.Configuration["Auth:ConnectionString"] ?? "Data Source=auth.db");
    options.UseOpenIddict();
});
var dataProtectionPath = builder.Configuration["Auth:DataProtectionKeysPath"];
var dataProtectionBuilder = builder.Services.AddDataProtection().SetApplicationName("MultiMcpConnectionPool");
if (!string.IsNullOrWhiteSpace(dataProtectionPath))
{
    Directory.CreateDirectory(dataProtectionPath);
    dataProtectionBuilder.PersistKeysToFileSystem(new DirectoryInfo(dataProtectionPath));
}
else if (builder.Environment.IsDevelopment() && OperatingSystem.IsWindows())
{
    dataProtectionBuilder.ProtectKeysWithDpapi();
}
if (oauthCertificate is not null) dataProtectionBuilder.ProtectKeysWithCertificate(oauthCertificate);
builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme;
}).AddCookie(CookieAuthenticationDefaults.AuthenticationScheme, options =>
{
    options.Cookie.Name = "multi-mcp-auth";
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.SameSite = SameSiteMode.Lax;
    options.SlidingExpiration = true;
    options.ExpireTimeSpan = TimeSpan.FromMinutes(10);
});
builder.Services.AddAuthorization(options => options.AddPolicy("McpTools", policy =>
    policy.RequireAuthenticatedUser().RequireAssertion(context => context.User.HasScope("mcp:tools"))));
builder.Services.AddAntiforgery(options =>
{
    options.Cookie.Name = "multi-mcp-antiforgery";
    options.Cookie.HttpOnly = true;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.Cookie.SameSite = SameSiteMode.Strict;
});
builder.Services.AddRateLimiter(options =>
{
    options.AddPolicy("registration", context => RateLimitPartition.GetFixedWindowLimiter(
        context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 10,
            Window = TimeSpan.FromMinutes(10),
            QueueLimit = 0,
            AutoReplenishment = true
        }));
    options.AddPolicy("oauth", context => RateLimitPartition.GetFixedWindowLimiter(
        context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 30,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0,
            AutoReplenishment = true
        }));
    options.AddPolicy("mcp", context => RateLimitPartition.GetFixedWindowLimiter(
        context.User.FindFirst(Claims.Subject)?.Value ?? context.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 120,
            Window = TimeSpan.FromMinutes(1),
            QueueLimit = 0,
            AutoReplenishment = true
        }));
});

builder.Services.AddOpenIddict()
    .AddCore(options => options.UseEntityFrameworkCore().UseDbContext<AuthenticationDbContext>())
    .AddServer(options =>
    {
        options.SetIssuer(issuer)
            .SetAuthorizationEndpointUris("/connect/authorize")
            .SetTokenEndpointUris("/connect/token");
        options.AllowAuthorizationCodeFlow().AllowRefreshTokenFlow();
        options.RequireProofKeyForCodeExchange();
        options.RegisterScopes("mcp:tools");
        options.RegisterResources(resource);
        options.AddEventHandler<OpenIddict.Server.OpenIddictServerEvents.HandleConfigurationRequestContext>(handler =>
            handler.UseInlineHandler(context =>
            {
                // MCP Inspector and other public MCP clients need dynamic client registration.
                // OpenIddict owns the OAuth discovery endpoint, so publish our registration
                // endpoint through its configuration event rather than a competing HTTP route.
                context.Metadata["registration_endpoint"] = issuerBase + "/connect/register";
                context.Metadata["token_endpoint_auth_methods_supported"] =
                    System.Collections.Immutable.ImmutableArray.Create<string?>("none");
                context.Metadata["code_challenge_methods_supported"] =
                    System.Collections.Immutable.ImmutableArray.Create<string?>("S256");
                return default;
            }));
        options.DisableAccessTokenEncryption();
        options.SetAccessTokenLifetime(TimeSpan.FromMinutes(15));
        options.SetRefreshTokenLifetime(TimeSpan.FromDays(30));

        if (oauthCertificate is not null)
        {
            options.AddSigningCertificate(oauthCertificate).AddEncryptionCertificate(oauthCertificate);
        }
        else if (builder.Environment.IsDevelopment())
        {
            options.AddDevelopmentSigningCertificate().AddDevelopmentEncryptionCertificate();
        }

        var aspNetCore = options.UseAspNetCore()
            .EnableAuthorizationEndpointPassthrough();
        if (builder.Environment.IsDevelopment()) aspNetCore.DisableTransportSecurityRequirement();
    })
    .AddValidation(options =>
    {
        options.UseLocalServer();
        options.AddAudiences(resource);
        options.UseAspNetCore();
    });

builder.Services.AddMcpServer().WithHttpTransport().WithTools<ZohoCrmTools>().AddAuthorizationFilters();

var app = builder.Build();
app.UseForwardedHeaders();
if (!app.Environment.IsDevelopment()) app.UseHsts();
app.Use(async (context, next) =>
{
    var origins = builder.Configuration.GetSection("Mcp:AllowedOrigins").Get<string[]>() ?? [];
    if (context.Request.Path.StartsWithSegments("/mcp") && context.Request.Headers.Origin.Count > 0 &&
        !origins.Contains(context.Request.Headers.Origin.ToString(), StringComparer.OrdinalIgnoreCase))
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        return;
    }
    await next();
    if (context.Request.Path.StartsWithSegments("/mcp") && context.Response.StatusCode == StatusCodes.Status401Unauthorized)
    {
        context.Response.Headers.WWWAuthenticate = $"Bearer scope=\"mcp:tools\", resource_metadata=\"{issuerBase}/.well-known/oauth-protected-resource/mcp\"";
    }
});
app.UseAuthentication();
app.UseRateLimiter();
app.UseAuthorization();

AuthenticationEndpoints.Map(app, builder, issuer, issuerBase, resource);

await using (var scope = app.Services.CreateAsyncScope())
{
    var database = scope.ServiceProvider.GetRequiredService<AuthenticationDbContext>();
    await database.Database.EnsureCreatedAsync();
}
app.Run();
