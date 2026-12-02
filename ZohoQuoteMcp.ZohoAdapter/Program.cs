using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using System.Security.Cryptography.X509Certificates;

var builder = WebApplication.CreateBuilder(args);
var configuredKeyPath = builder.Configuration["DataProtection:KeysPath"];
if (string.IsNullOrWhiteSpace(configuredKeyPath) && !builder.Environment.IsDevelopment())
    throw new InvalidOperationException("Production requires DataProtection:KeysPath for the Zoho token key ring.");

var keyPath = !string.IsNullOrWhiteSpace(configuredKeyPath)
    ? configuredKeyPath
    : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "MultiMcpConnectionPool", "ZohoAdapter", "keys");

// Older development builds stored keys under bin/<configuration>/net9.0/keys.
// Copy that key ring once so the existing encrypted Zoho refresh tokens survive the .NET 10 upgrade.
if (builder.Environment.IsDevelopment() && string.IsNullOrWhiteSpace(configuredKeyPath) && !Directory.Exists(keyPath))
{
    var currentOutput = new DirectoryInfo(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
    var configurationDirectory = currentOutput.Parent;
    var legacyKeyRings = configurationDirectory?.EnumerateDirectories()
        .Where(directory => !directory.FullName.Equals(currentOutput.FullName, StringComparison.OrdinalIgnoreCase))
        .Select(directory => Path.Combine(directory.FullName, "keys"))
        .Where(Directory.Exists)
        .ToArray() ?? [];

    if (legacyKeyRings.Length == 1)
    {
        Directory.CreateDirectory(keyPath);
        foreach (var sourceFile in Directory.EnumerateFiles(legacyKeyRings[0], "*", SearchOption.AllDirectories))
        {
            var relativePath = Path.GetRelativePath(legacyKeyRings[0], sourceFile);
            var destination = Path.Combine(keyPath, relativePath);
            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
            File.Copy(sourceFile, destination, overwrite: false);
        }
    }
}

Directory.CreateDirectory(keyPath);
var dataProtection = builder.Services.AddDataProtection().SetApplicationName("MultiMcpConnectionPool.ZohoAdapter").PersistKeysToFileSystem(new DirectoryInfo(keyPath));
var dataProtectionCertificatePath = builder.Configuration["DataProtection:CertificatePath"];
if (!string.IsNullOrWhiteSpace(dataProtectionCertificatePath))
{
    var certificate = X509CertificateLoader.LoadPkcs12FromFile(dataProtectionCertificatePath, builder.Configuration["DataProtection:CertificatePassword"], X509KeyStorageFlags.EphemeralKeySet);
    dataProtection.ProtectKeysWithCertificate(certificate);
}
else if (builder.Environment.IsDevelopment() && OperatingSystem.IsWindows())
{
    dataProtection.ProtectKeysWithDpapi();
}
else if (!builder.Environment.IsDevelopment())
{
    throw new InvalidOperationException("Production requires a Data Protection certificate for the Zoho token key ring.");
}
builder.Services.AddMemoryCache();
builder.Services.AddSingleton<IZohoConnectionRepository, ZohoConnectionRepository>();
builder.Services.AddHttpClient<IZohoAccessTokenProvider, ZohoAccessTokenProvider>(client => client.Timeout = TimeSpan.FromSeconds(20));
builder.Services.AddHttpClient<IZohoCrmClient, ZohoCrmClient>(client => client.Timeout = TimeSpan.FromSeconds(30));
var app = builder.Build();
app.Use(async (context, next) =>
{
    if (context.Request.Path == "/health") { await next(); return; }
    var expected = builder.Configuration["ServiceAuth:ApiKey"];
    var provided = context.Request.Headers["X-Service-Key"].ToString();
    if (string.IsNullOrWhiteSpace(expected) || !ServiceKeyValidator.FixedEquals(provided, expected))
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        return;
    }
    await next();
});
ZohoAdapterEndpoints.Map(app);
app.Run();
