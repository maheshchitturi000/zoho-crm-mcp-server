using Microsoft.EntityFrameworkCore;
using OpenIddict.EntityFrameworkCore.Models;

public sealed class AuthenticationDbContext(DbContextOptions<AuthenticationDbContext> options) : DbContext(options)
{
    public DbSet<ZohoOAuthTransaction> ZohoOAuthTransactions => Set<ZohoOAuthTransaction>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);
        builder.UseOpenIddict();
        builder.Entity<ZohoOAuthTransaction>().HasKey(x => x.Id);
    }
}

public sealed class ZohoOAuthTransaction
{
    public string Id { get; set; } = "";
    public string Purpose { get; set; } = "";
    public string ProtectedReturnUrl { get; set; } = "";
    public DateTimeOffset ExpiresAt { get; set; }
}
