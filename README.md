# Zoho CRM MCP Server

A .NET 10 learning project that lets an MCP-compatible AI client search and read selected records in a user's Zoho CRM account. It demonstrates how an MCP server can expose business APIs as tools while using OAuth to connect each user to their own Zoho account.

The service is read-only: it can search products, accounts, and quotes and retrieve selected record details. It does not create, edit, or delete CRM records.

## How it works

```mermaid
flowchart LR
    C[AI client / MCP Inspector] <-->|MCP + OAuth| G[Zoho CRM MCP Gateway]
    G <-->|private HTTP + service key| A[Zoho Adapter]
    A <-->|Zoho OAuth refresh + CRM API| Z[Zoho CRM]
    G <-->|OpenIddict data| D[(SQLite)]
```

1. The MCP client discovers the Gateway's OAuth metadata and registers as a public client.
2. Authorization uses OAuth Authorization Code with PKCE (`S256`).
3. The user signs in to Zoho and grants the requested read scopes.
4. The Gateway verifies the Zoho user and organization, then passes the refresh token to the private Adapter.
5. The user approves MCP access. The client receives a short-lived MCP access token and can call the exposed tools.
6. The Adapter obtains a Zoho access token as needed and makes the read-only CRM API request.

## MCP tools

| Tool | Purpose |
| --- | --- |
| `SearchProducts(name)` | Find Zoho CRM products by name. |
| `SearchAccounts(name)` | Find accounts by name. |
| `SearchQuotes(subject)` | Find quotes by subject. |
| `GetProduct(productId)` | Retrieve allowlisted summary fields for a product. |
| `GetAccount(accountId)` | Retrieve allowlisted summary fields for an account. |
| `GetQuote(quoteId)` | Retrieve allowlisted summary fields for a quote. |

Example prompts: `Search for products containing Laptop` or `Search for the Acme renewal quote and show its details.`

## Services

- **ZohoQuoteMcp.Gateway** hosts the MCP endpoint, OpenIddict authorization server, Zoho OAuth flow, consent page, and MCP tool definitions.
- **ZohoQuoteMcp.ZohoAdapter** privately stores a protected refresh token in memory and calls the Zoho CRM API.
- **SQLite** stores Gateway OAuth client and token records. It does not store Zoho connection tokens.

## Demo storage limitation

Zoho connections use a 10-minute sliding in-memory cache. The Adapter restart, or ten minutes without activity, removes the connection and the user must connect Zoho again. The cache is local to one Adapter process and is not shared across instances. This is intentional for learning and demonstration; this configuration is **not production-ready** and is not suitable for multi-instance hosting such as a Vercel deployment. Use durable shared storage before deploying for real users.

## Zoho OAuth setup

1. Create a **Server-based Application** in the Zoho API Console.
2. Register this callback URL for local development: `https://localhost:7008/connect/zoho/callback`.
3. Configure the Zoho client ID and client secret in Gateway User Secrets. Configure the same randomly generated `ServiceAuth:ApiKey` in User Secrets for both projects.
4. The Gateway requests these read scopes:

   `ZohoCRM.modules.products.READ,ZohoCRM.modules.accounts.READ,ZohoCRM.modules.quotes.READ,ZohoCRM.users.READ,ZohoCRM.org.READ`

`users.READ` and `org.READ` identify the connected Zoho user and organization. Zoho remains responsible for enforcing that user's permissions.

## Run locally

Prerequisites: Visual Studio 2026 or the .NET 10 SDK, a Zoho CRM account, and a Zoho Server-based OAuth application. Trust the ASP.NET Core development certificate if required:

```powershell
dotnet dev-certs https --trust
```

Start both projects using the `MultiMcpConnectionPool` solution's multiple-startup configuration. The Gateway listens on `https://localhost:7008`; the Adapter listens on `https://localhost:7162`. Add the Gateway callback URL above to the Zoho API Console, then configure the MCP client to connect to:

```text
https://localhost:7008/mcp
```

External AI clients cannot reach `localhost`; they need a public HTTPS deployment or a supported secure tunnel.

## Source layout

- `ZohoQuoteMcp.Gateway/Program.cs` — dependency injection, middleware, OpenIddict, and MCP server setup.
- `ZohoQuoteMcp.Gateway/AuthenticationDbContext.cs` — Gateway OAuth persistence model.
- `ZohoQuoteMcp.Gateway/AuthenticationEndpoints.cs` — OAuth, Zoho connection, consent, and disconnect routes.
- `ZohoQuoteMcp.Gateway/ZohoCrmTools.cs` — MCP tools and Gateway-to-Adapter HTTP client.
- `ZohoQuoteMcp.ZohoAdapter/Program.cs` — Adapter service setup and service-key validation.
- `ZohoQuoteMcp.ZohoAdapter/ZohoAdapterEndpoints.cs` — private connection and CRM routes.
- `ZohoQuoteMcp.ZohoAdapter/ZohoCrmClient.cs` — Zoho CRM API requests.
- `ZohoQuoteMcp.ZohoAdapter/ZohoAccessTokenProvider.cs` — Zoho access-token refresh.
- `ZohoQuoteMcp.ZohoAdapter/ZohoConnectionRepository.cs` — 10-minute in-memory connection cache.

## Security notes

- OAuth uses Authorization Code with PKCE (`S256`). MCP access tokens last 15 minutes; OpenIddict manages refresh tokens.
- The Zoho refresh token is protected using ASP.NET Core Data Protection before being placed in the Adapter cache.
- The Adapter is not exposed to the host by the Docker Compose configuration and requires a separate service API key.
- Keep credentials out of committed configuration files. Use User Secrets locally and a secret manager for deployment. Rotate any credential that has been exposed.

For deployment configuration, see `.env.example` and `docker-compose.yml`. The Docker Compose setup requires a TLS reverse proxy and certificates; it retains the demo's volatile Adapter cache and should not be used as a production deployment.
