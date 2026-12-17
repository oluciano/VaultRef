# VaultRef

**Put secret references straight into `appsettings.json`. Get plain values in your options classes.**

VaultRef is a `Microsoft.Extensions.Configuration` provider for [HashiCorp Vault](https://www.vaultproject.io/) and
[OpenBao](https://openbao.org/). Your configuration keeps its normal shape; only the values that are secrets point
to Vault. Everything else stays where it is.

```json
{
  "Kafka": {
    "BootstrapServers": "broker:9092",
    "Topic": "customer-registrations",
    "SaslUsername": "vault:services_account/svc-customer#username",
    "SaslPassword": { "from": "vault:services_account/svc-customer", "key": "password" }
  }
}
```

```csharp
builder.Configuration.AddVault();                       // one line

builder.Services.Configure<KafkaOptions>(builder.Configuration.GetSection("Kafka"));
// KafkaOptions.SaslPassword is the real password. Nothing else in your code changes.
```

> **Not affiliated.** VaultRef is an independent open-source project. It is not made, endorsed or supported by
> HashiCorp, IBM or the OpenBao project. "Vault" is a trademark of its owner.

## Why

Teams that run on Kubernetes or Cloud Foundry end up with settings scattered across `appsettings`, ConfigMaps,
pipeline variables and Vault, and rotating one value turns into a hunt. VaultRef keeps **one declarative file per app**
where each value is either a literal or a pointer to a secret, so you can see at a glance what comes from Vault, and
change it without touching code.

- **No code changes** to existing options classes: references are resolved *before* binding.
- **Secrets never live in the file**, only their location. The file is safe to commit.
- **Authentication without a bootstrap secret** on Kubernetes (service account JWT), AppRole elsewhere.
- **Reload on demand** when a password was rotated, with optional, low-load polling.

## Install

```
dotnet add package VaultRef
```

Targets `net8.0` and `net10.0`. The only dependency is `Microsoft.Extensions.Configuration`.

## Quick start

1. Add a `Vault` section and your references to `appsettings.json`:

   ```json
   {
     "Vault": {
       "Address": "https://vault.example.com:8200",
       "Mount": "secret",
       "Auth": { "Method": "Kubernetes", "Role": "my-app" }
     },
     "Db": {
       "Host": "db.internal",
       "Password": "vault:databases/orders#password"
     }
   }
   ```

2. Call `AddVault()`:

   ```csharp
   var builder = WebApplication.CreateBuilder(args);
   builder.Configuration.AddVault();
   ```

`AddVault()` loads `appsettings.json` (required) and `appsettings.{Environment}.json` (optional, overrides the first)
from the application folder. The environment comes from `DOTNET_ENVIRONMENT`, then `ASPNETCORE_ENVIRONMENT`, then
`Production`. The `Vault` section of the environment file wins if it has one, so each environment can point to its own server.

## Reference syntax

| Form | Example |
|------|---------|
| Short | `"vault:path/to/secret#field"` |
| Object | `{ "from": "vault:path/to/secret", "key": "field" }` |

- `path` is relative to the KV mount (`Vault:Mount`, default `secret`), KV **version 2**.
- An object is a reference only if it has exactly `from` and `key`. Any other object is an ordinary section.
- Several fields of the same secret cost one request.
- A missing secret or field fails at startup with a message that names the configuration key.

## Authentication

Set `Vault:Auth:Method`.

### Kubernetes (recommended inside a cluster)

No secret to deliver: the pod's service account token is exchanged for a Vault token.

```json
"Auth": { "Method": "Kubernetes", "Role": "my-app" }
```

Optional: `JwtPath` (default `/var/run/secrets/kubernetes.io/serviceaccount/token`), `Mount` (default `kubernetes`).

### AppRole (VMs, Cloud Foundry, CI)

```json
"Auth": { "Method": "AppRole", "RoleId": "…", "SecretIdEnv": "VAULT_SECRET_ID" }
```

The `role_id` is not secret on its own and may be in the file. The `secret_id` is the credential: give it through
`SecretIdEnv` (name of an environment variable) or `SecretIdFile` (path of a mounted file). Writing
`"SecretId": "…"` or `"Token": "…"` directly in the file is **rejected at startup**.

### Token (local development only)

```json
"Auth": { "Method": "Token", "TokenEnv": "VAULT_TOKEN" }
```

Tokens are renewed by logging in again shortly before they expire. If Vault revokes a token early, VaultRef logs in
again and retries the read once.

## When a secret is rotated

Reloading is **explicit by default**: nothing polls Vault unless you turn it on.

### Reload on demand

```csharp
IConfigurationRoot config = builder.Configuration;   // or the root you built

// Re-reads Vault and notifies IOptionsMonitor / IChangeToken listeners if a value changed.
await config.RefreshVaultAsync();

// Retry once, after a refresh, when a connection fails because of a credential:
var producer = await config.WithRefreshOnAuthFailureAsync(
    ex => ex is KafkaException { Error.Code: ErrorCode.SaslAuthenticationFailed },
    () => CreateProducerAsync(config));
```

You decide what counts as a credential failure, because you know your client's exception types. Reloads are limited
to one every 5 seconds per source so a persistent failure cannot flood Vault. If Vault is unreachable, the previous
values stay in place.

> **Important:** reloading configuration does not reconnect anything. A Kafka producer or database pool that is
> already connected keeps the old credential until your code recreates it.

### Optional polling

```json
"Vault": {
  "Polling": { "Enabled": true, "IntervalSeconds": 60, "JitterPercent": 30, "MaxBackoffSeconds": 600 }
}
```

Designed not to hurt Vault:

- one poller per process, not per secret;
- it asks only for each secret's **version** (metadata), never its value, and reloads only when a version changed;
- each wait is jittered (±30% by default) so instances do not poll in lockstep;
- failures and HTTP 429 back off exponentially up to `MaxBackoffSeconds`, while the last known good values keep being served;
- the minimum interval is 15 seconds.

Polling needs `read` on **both** `secret/data/<path>` and `secret/metadata/<path>`:

```hcl
path "secret/data/services_account/*"     { capabilities = ["read"] }
path "secret/metadata/services_account/*" { capabilities = ["read"] }
```

Failed cycles are never silent:

```csharp
builder.Configuration.AddVault(o => o.OnPollingFailed = ex => logger.LogWarning(ex, "Vault polling failed"));
```

For large clusters, running Vault Agent or the Vault Secrets Operator (one fetcher per node) is the usual way to
reduce load further.

## Customising

```csharp
builder.Configuration.AddVault(o =>
{
    o.FileName    = "settings";                 // settings.json / settings.{Env}.json
    o.Directory   = "/etc/my-app";
    o.Environment = "Staging";
    o.Options     = new VaultOptions { Address = new Uri("https://vault"), Auth = new AppRoleAuth("role", "secret") };
    o.Store       = new MyOwnSecretStore();     // any ISecretStore: tests, another backend
});
```

Lower-level pieces are public too: `AddVaultJsonFile(path, …)`, `VaultSecretStore`, `VaultOptions`, the auth
classes (`AppRoleAuth`, `KubernetesAuth`, `TokenAuth`), `ISecretStore`, `IRefreshableSecretStore`, `VaultReference`.

## Security notes

- Only references are stored in configuration files; values exist in process memory.
- Error messages never include credentials or secret values.
- Give each application its own Vault role and a policy limited to its own paths (least privilege).
- Use HTTPS to your Vault server outside of local development.
- `secret_id` / tokens are accepted only through environment variables or mounted files.

## Status and limitations

What has been verified, and how:

| Area | How it is verified |
|------|--------------------|
| Reference syntax, `appsettings` + environment files, reload, polling logic | Unit tests (39) |
| KV v2 reads, AppRole login, least-privilege policy, rotation detected by polling | Run against a real Vault |
| Kubernetes login: pod service account, unauthorised account rejected, least privilege, rotation inside a running pod | End-to-end on a real cluster ([kind](https://kind.sigs.k8s.io/)), against **HashiCorp Vault** and **OpenBao** (`deploy/kind/e2e.sh`) |

Not supported: KV version 1, other file formats (YAML, `.env`), dynamic secrets (database credentials), Vault
namespaces, and TLS settings beyond passing your own `HttpClient`. Contributions and issues are welcome.

## End-to-end test on Kubernetes

`deploy/kind/e2e.sh` creates a throwaway [kind](https://kind.sigs.k8s.io/) cluster, runs Vault inside it, enables
Kubernetes auth, deploys the sample as a pod and checks four things: the pod logs in with its service account
(no secret delivered to the app); a service account that is not bound to the role is rejected; the app's token
cannot read other paths; and a password rotated in Vault is picked up by the running pod through polling.
It needs `docker`, `kind`, `kubectl` and `dotnet`, and deletes the cluster at the end (`KEEP=1` keeps it).
Run it against either server with `BACKEND=vault` (default) or `BACKEND=openbao`.

## Try it locally

```bash
docker compose up -d                 # Vault in dev mode on http://127.0.0.1:8200 (root token: dev-root-token)

# Seed a secret for the sample:
curl -s -H "X-Vault-Token: dev-root-token" -X POST \
  -d '{"data":{"username":"svc-customer","password":"s3cr3t"}}' \
  http://127.0.0.1:8200/v1/secret/data/services_account/svc-customer

VAULT_TOKEN=dev-root-token dotnet run --project samples/VaultRef.Sample
dotnet test
```

The compose file is for development only: dev mode keeps everything in memory behind a well-known token.

## License

[MIT](LICENSE)
