# Configuration Reference

Keyveil is configured with a single YAML (or JSON) file, validated strictly on startup and on `SIGHUP` hot reload. Unknown fields are rejected (`deny_unknown_fields`) so typos never silently weaken security.

## IDE Autocomplete (JSON Schema)

Add this comment as line 1 of your `keyveil.yaml`:

```yaml
# yaml-language-server: $schema=./schema/keyveil.schema.json
```

Regenerate or inspect the schema anytime:

```bash
keyveil schema --out schema/keyveil.schema.json
```

---

## How "Magic" Backend & Secret Resolution Works

For every authenticated request, Keyveil resolves the target service in this exact priority order:

1. **`X-Keyveil-Service` header** (configurable via `security.service_header`).
2. **`Host` header** matching any service's `hosts` list (port ignored).
3. **Longest matching `path_prefix`** configured on a service (stripped unless `strip_prefix: false`).
4. **Built-in `/s/<service>/...` prefix** (when `security.enable_path_routing: true`, the default).
5. **Pure Magic mode:** if the authenticated caller has **exactly 1** bound service, Keyveil automatically routes directly to it — callers simply point their SDK `base_url` at Keyveil with their virtual key!
6. **Caller `default_service`** fallback when a caller has multiple bound services.

Once the service is resolved:
- Keyveil verifies the caller has a binding for that service (`403 Forbidden` otherwise).
- Keyveil evaluates `allow_methods`, `deny_paths` (always wins), and `allow_paths` on the **normalized** upstream path.
- Keyveil picks `binding.secret` if defined (per-caller secret override!), otherwise `service.secret`.
- Keyveil picks `binding.inject` if defined, otherwise `service.inject`.

---

## Secret URI Formats

| Scheme | Example | Notes |
| --- | --- | --- |
| `gcp://` (shorthand) | `gcp://openai-api-key` | Uses `secrets.gcp.default_project` and version `latest` |
| `gcp://` (versioned) | `gcp://openai-api-key:3` | Pinned Secret Manager version `3` |
| `gcp://` (full resource) | `gcp://projects/my-proj/secrets/my-key/versions/latest` | Cross-project secret access |
| `env://` | `env://OPENAI_API_KEY` | Process environment variable |
| `file://` | `file:///run/secrets/api_key` | Kubernetes CSI / Docker secret mount (trailing `\r\n` trimmed) |
| `static://` | `static://dev-only-token` | Dev/testing only (logs startup warning) |

### GCP Secret Manager Authentication Order

1. `secrets.gcp.credentials_file` (in YAML) or `GOOGLE_APPLICATION_CREDENTIALS` env var — supports both `service_account` JSON keys and `authorized_user` ADC files.
2. Local `gcloud` Application Default Credentials (`~/.config/gcloud/application_default_credentials.json`).
3. **GCP Metadata Server** (`http://metadata.google.internal`) — works automatically with zero keys on Cloud Run, GKE Workload Identity, and Compute Engine.

---

## Injection Strategies (`inject`)

### 1. `bearer`
```yaml
inject:
  type: bearer
```
Injects `Authorization: Bearer <secret>`.

### 2. `header`
```yaml
inject:
  type: header
  name: "PRIVATE-TOKEN"
  prefix: "" # optional, e.g. "Token " or "ApiKey "
```

### 3. `basic`
```yaml
inject:
  type: basic
  username: "service-bot" # omit if secret itself is "user:pass"
```
Injects `Authorization: Basic base64(<username>:<secret>)`.

### 4. `query`
```yaml
inject:
  type: query
  param: "api_key"
```
Appends `?<param>=<url-encoded-secret>` to the upstream query string (never logged).

### 5. `oauth2_client_credentials`
```yaml
inject:
  type: oauth2_client_credentials
  token_url: "https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token"
  client_id: "<app-client-id>"
  scope: "https://graph.microsoft.com/.default"
  auth_method: body # "body" (default: Entra ID, Salesforce) or "basic" (SAP, Okta)
  extra_params: {}  # optional extra form fields (e.g. audience, resource)
```
Uses the resolved secret as `client_secret`, caches the minted `access_token` in zeroized RAM with single-flight coalescing, injects `Authorization: Bearer <access_token>`, and refreshes on `401`.

---

## Caller Policies & Limits

```yaml
callers:
  - name: "contractor-bot"
    enabled: true
    expires_at: "2026-12-31T23:59:59Z"
    virtual_key_hash: "sha256:..."
    services:
      - service: "gitlab"
        secret: "gcp://gitlab-readonly-token" # per-caller override
        allow_methods: ["GET", "HEAD"]
        allow_paths: ["/api/v4/projects/**"]
        deny_paths: ["/api/v4/projects/*/variables/**"]
    rate_limit:
      requests_per_minute: 60
      burst: 10
```

### Path Glob Rules
- `*` matches any characters **within a single path segment** (does not cross `/`).
- `**` matches **across path segments** (zero or more characters including `/`).
- `?` matches a single non-`/` character.
- `deny_paths` is always evaluated **before** `allow_paths`.
