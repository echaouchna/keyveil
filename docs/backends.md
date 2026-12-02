# Backend Compatibility & Integration Recipes

## Supported Backends

Keyveil works with **any HTTP/1.1, HTTP/2, REST, GraphQL, SSE, or OData API** — including enterprise SaaS and cloud APIs that use OAuth2 Client Credentials, Bearer tokens, API key headers, Basic Auth, or query keys.

| Backend | Works out of the box? | Recommended `inject.type` |
| --- | --- | --- |
| **Microsoft Graph API** | Yes | `oauth2_client_credentials` (`auth_method: body`) |
| **SharePoint Online** (via Graph or SharePoint REST) | Yes | `oauth2_client_credentials` (`auth_method: body`) |
| **Salesforce REST / Bulk / Composite API** | Yes | `oauth2_client_credentials` (`auth_method: body`) |
| **SAP S/4HANA / BTP OData & REST APIs** | Yes | `oauth2_client_credentials` (`auth_method: basic`) or `basic` |
| **OpenAI / Anthropic / Gemini / Mistral** | Yes (including SSE streaming) | `bearer` or `header` |
| **GitLab / GitHub / Jira / Confluence / ServiceNow** | Yes | `bearer`, `header`, or `basic` |
| **Oracle Database via ORDS** (Oracle REST Data Services) | Yes | `oauth2_client_credentials` or `basic` |
| **Raw DB wire protocols** (Oracle TNS/1521, Postgres/5432, MySQL/3306) | **No** (see below) | Use protocol-native proxies or REST gateways |

---

## Enterprise Recipes

### Microsoft Graph & SharePoint Online

```yaml
services:
  msgraph:
    upstream: "https://graph.microsoft.com"
    secret: "gcp://entra-app-client-secret"
    inject:
      type: oauth2_client_credentials
      token_url: "https://login.microsoftonline.com/<TENANT_ID>/oauth2/v2.0/token"
      client_id: "<APPLICATION_CLIENT_ID>"
      scope: "https://graph.microsoft.com/.default"
      auth_method: body
```

Example scoped caller (read-only SharePoint sites & drives):

```yaml
callers:
  - name: "sp-indexer"
    gcp_service_account: "sp-indexer@my-proj.iam.gserviceaccount.com"
    services:
      - service: "msgraph"
        allow_methods: ["GET"]
        allow_paths: ["/v1.0/sites/**", "/v1.0/drives/**"]
```

### Salesforce REST API

```yaml
services:
  salesforce:
    upstream: "https://my-org.my.salesforce.com"
    secret: "gcp://salesforce-connected-app-secret"
    inject:
      type: oauth2_client_credentials
      token_url: "https://my-org.my.salesforce.com/services/oauth2/token"
      client_id: "<CONNECTED_APP_CONSUMER_KEY>"
      auth_method: body
```

### SAP S/4HANA / SAP BTP OData

```yaml
services:
  sap-odata:
    upstream: "https://my-tenant.s4hana.cloud.sap"
    secret: "gcp://sap-oauth-client-secret"
    inject:
      type: oauth2_client_credentials
      token_url: "https://my-tenant.authentication.eu10.hana.ondemand.com/oauth/token"
      client_id: "<SAP_CLIENT_ID>"
      auth_method: basic
    static_headers:
      Accept: "application/json"
```

### Oracle Database (via Oracle REST Data Services — ORDS)

```yaml
services:
  oracle-ords:
    upstream: "https://ords.internal.example.com"
    secret: "gcp://oracle-ords-password"
    inject:
      type: basic
      username: "ORDS_READONLY"
```

---

## What About Raw Database Protocols (Oracle TNS, Postgres, MySQL, SQL Server)?

Raw database protocols are **not HTTP**:
- **Oracle SQL\*Net / TNS (port 1521)** uses a proprietary binary handshake (`O5LOGON` challenge-response) and session-level state.
- **PostgreSQL (5432)** and **MySQL (3306)** use binary startup packets, `STARTTLS` upgrades, and SCRAM-SHA-256 / `caching_sha2_password` handshakes.

Keyveil intentionally stays **HTTP/1.1 + HTTP/2 focused** so it remains a tiny, zero-dependency, auditable, sub-millisecond binary.

To give callers secretless access to **Oracle or other SQL databases**, you have two proven patterns:
1. **Expose curated endpoints via HTTP** (e.g. **Oracle ORDS**, **PostgREST**, or a thin read-only query API) and place **Keyveil** in front of it. This also gives you fine-grained path/method allowlists and structured HTTP audit logs.
2. **Use a wire-protocol database proxy** built specifically for SQL engines (such as **Google Cloud SQL Auth Proxy**, **Teleport Database Access**, **HashiCorp Boundary**, or **CyberArk Secretless Broker**).
