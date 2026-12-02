# Multi MCP Connection Pool

A .NET 10 learning project that exposes read-only Zoho CRM operations through the Model Context Protocol (MCP). An MCP client connects to the Gateway, completes OAuth authorization, and can search or retrieve products, accounts, and quotes from the connected Zoho CRM account.

## Architecture

- **Gateway** hosts the MCP endpoint, OpenIddict authorization server, dynamic client registration, Zoho OAuth callback, and consent flow.
- **Zoho Adapter** is a private service. It stores the protected Zoho refresh token in a 10-minute sliding in-memory cache and makes Zoho CRM API calls.
- **SQLite** persists the Gateway's OpenIddict clients, authorizations, and tokens. It does not persist Zoho connections.

The Adapter cache is intentionally volatile for this learning/demo configuration. An Adapter restart or 10 minutes of inactivity clears the Zoho connection and requires reconnecting. Multiple Adapter instances do not share this cache. Replace it with durable shared storage before using the project as a multi-instance or production service.

## OAuth flow

1. The MCP client discovers the Gateway's protected-resource and OAuth metadata.
2. The client registers as a public OAuth client and starts Authorization Code with PKCE (`S256`).
3. The Gateway redirects the user to Zoho for sign-in and consent.
4. The Gateway callback exchanges Zoho's one-time code and verifies the Zoho user and organization.
5. The Gateway sends the Zoho refresh token to the private Adapter, which protects it with ASP.NET Core Data Protection and caches it in memory.
6. The user approves MCP scopes. The Gateway issues a short-lived MCP access token; MCP requests then use the associated Zoho connection.

Zoho credentials belong to the service operator. Each MCP user authorizes their own Zoho account. The service does not store a Zoho password or use a deployment-wide Zoho refresh token.

## Projects and source files

- `ZohoQuoteMcp.Gateway/Program.cs` configures hosting, authentication, OpenIddict, and the MCP server.
- `ZohoQuoteMcp.Gateway/AuthenticationDbContext.cs` configures OpenIddict and short-lived OAuth transactions in SQLite.
- `ZohoQuoteMcp.Gateway/AuthenticationEndpoints.cs` maps OAuth, Zoho connection, consent, and disconnect endpoints.
- `ZohoQuoteMcp.Gateway/ZohoCrmTools.cs` defines the MCP tools and the private Adapter HTTP client.
- `ZohoQuoteMcp.ZohoAdapter/Program.cs` configures the private Adapter service.
- `ZohoQuoteMcp.ZohoAdapter/ZohoAdapterEndpoints.cs` maps connection and CRM API endpoints.
- `ZohoQuoteMcp.ZohoAdapter/ZohoCrmClient.cs` calls Zoho CRM; `ZohoAccessTokenProvider.cs` exchanges the stored refresh token for an access token.
- `ZohoQuoteMcp.ZohoAdapter/ZohoConnectionRepository.cs` implements the in-memory connection cache.

## Zoho application setup

1. Create a **Server-based Application** in the Zoho API Console.
2. Register the exact callback URI: `https://<your-host>/connect/zoho/callback`.
3. Configure the Zoho client ID, client secret, callback URI, and Accounts domain as Gateway secrets/settings.
4. The service requests these read scopes:

   `ZohoCRM.modules.products.READ,ZohoCRM.modules.accounts.READ,ZohoCRM.modules.quotes.READ,ZohoCRM.users.READ,ZohoCRM.org.READ`

The user and organization scopes identify the Zoho account for connection isolation. The callback validates Zoho's Accounts and API domains before using them.

## Local development

Use Visual Studio 2026 or the .NET 10 SDK. Trust the ASP.NET Core development certificate if needed:

```powershell
dotnet dev-certs https --trust
```

Set the same random `ServiceAuth:ApiKey` in User Secrets for both projects. Set `Zoho:ClientId` and `Zoho:ClientSecret` for the Gateway. Keep credentials out of committed `appsettings` files. The Gateway HTTPS profile uses port 7008; the Adapter uses port 7162. Add `https://localhost:7008/connect/zoho/callback` to the Zoho application for local testing.

Start both projects, then connect the MCP client to `https://localhost:7008/mcp`. An external client needs a public HTTPS endpoint or its supported tunnel.

## Docker Compose demonstration

The Compose file runs the Gateway and private Adapter on an internal network. It requires a TLS reverse proxy, production OAuth/Data Protection certificates, and environment values from `.env.example`. The Gateway port binds to localhost by default; expose it only to a trusted reverse proxy.

```powershell
Copy-Item .env.example .env
# Edit .env and create the certificate files listed in the deployment configuration.
docker compose up --build
```

The `auth-data` volume contains Gateway OAuth records and Data Protection keys. The `zoho-data` volume contains the Adapter Data Protection key ring; the actual Zoho refresh token is only in memory and is lost when the Adapter restarts. Do not use this volatile Adapter storage for a production deployment.

## MCP tools

- `SearchProducts(name)` searches products by name.
- `SearchAccounts(name)` searches accounts by name.
- `SearchQuotes(subject)` searches quotes by subject.
- `GetProduct(productId)`, `GetAccount(accountId)`, and `GetQuote(quoteId)` return allowlisted summary fields by record ID.

All exposed CRM operations are read-only. Record IDs and search text are validated before requests are sent to Zoho.

## Security notes

- OAuth Authorization Code requires PKCE `S256`; MCP access tokens last 15 minutes and refresh tokens are managed by OpenIddict.
- Zoho refresh tokens are protected with ASP.NET Core Data Protection before entering the Adapter cache. The cache is volatile and single-instance.
- The Adapter requires a separate service API key and is not published to the host in the Compose configuration.
- Secrets must be supplied through User Secrets for local development or a secret manager/environment configuration for deployment. Rotate any credential previously exposed in source or screenshots.
- This project is a learning/demo implementation, not production-ready while Zoho connection storage remains in-memory.
