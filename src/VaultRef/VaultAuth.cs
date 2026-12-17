using System.Net.Http.Json;
using System.Text.Json;

namespace VaultRef;

/// <summary>A Vault client token and the moment it stops being valid.</summary>
/// <param name="Value">The token.</param>
/// <param name="ExpiresAt">Expiry, or null when the token does not expire (e.g. a static dev token).</param>
public sealed record VaultToken(string Value, DateTimeOffset? ExpiresAt);

/// <summary>
/// How the application proves its identity to Vault. Use <see cref="KubernetesAuth"/> inside Kubernetes,
/// <see cref="AppRoleAuth"/> elsewhere (VMs, Cloud Foundry, CI), and <see cref="TokenAuth"/> only for local development.
/// </summary>
public abstract class VaultAuthMethod
{
    /// <summary>Logs in and returns a client token.</summary>
    /// <param name="http">An <see cref="HttpClient"/> whose base address is the Vault server.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="UnauthorizedAccessException">Vault rejected the credentials.</exception>
    public abstract Task<VaultToken> LoginAsync(HttpClient http, CancellationToken ct);

    /// <summary>POSTs to <c>v1/auth/{mount}/login</c> and extracts the client token.</summary>
    protected static async Task<VaultToken> PostLoginAsync(
        HttpClient http, string mount, object body, string what, CancellationToken ct)
    {
        using var resp = await http.PostAsJsonAsync($"v1/auth/{mount.Trim('/')}/login", body, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            // Never echo the request body: it contains credentials. Only the status and Vault's own error text.
            var detail = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            throw new UnauthorizedAccessException($"Vault login ({what}) failed: HTTP {(int)resp.StatusCode}. {detail}");
        }

        using var doc = await JsonDocument.ParseAsync(
            await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false), cancellationToken: ct).ConfigureAwait(false);
        var auth = doc.RootElement.GetProperty("auth");
        var lease = auth.GetProperty("lease_duration").GetInt64();
        return new VaultToken(
            auth.GetProperty("client_token").GetString()!,
            lease > 0 ? DateTimeOffset.UtcNow.AddSeconds(lease) : null);
    }
}

/// <summary>A static token. Intended for local development only (e.g. a Vault started in dev mode).</summary>
/// <param name="token">The Vault token.</param>
public sealed class TokenAuth(string token) : VaultAuthMethod
{
    /// <inheritdoc />
    public override Task<VaultToken> LoginAsync(HttpClient http, CancellationToken ct)
        => Task.FromResult(new VaultToken(token, null));
}

/// <summary>
/// Vault AppRole authentication (<c>role_id</c> + <c>secret_id</c>). The <c>secret_id</c> is the real credential:
/// deliver it through an environment variable or a mounted file, never through the committed configuration file.
/// </summary>
/// <param name="roleId">The role id (not secret on its own).</param>
/// <param name="secretId">The secret id (a credential).</param>
/// <param name="mount">The auth mount path. Default <c>approle</c>.</param>
public sealed class AppRoleAuth(string roleId, string secretId, string mount = "approle") : VaultAuthMethod
{
    /// <inheritdoc />
    public override Task<VaultToken> LoginAsync(HttpClient http, CancellationToken ct)
        => PostLoginAsync(http, mount, new { role_id = roleId, secret_id = secretId }, "AppRole", ct);
}

/// <summary>
/// Vault Kubernetes authentication: the pod's service account JWT is exchanged for a Vault token.
/// No secret has to be delivered to the application. The JWT file is re-read on every login because the
/// kubelet rotates projected tokens.
/// </summary>
/// <param name="role">The Vault role bound to the service account.</param>
/// <param name="jwtPath">Path of the service account token. Default <see cref="DefaultJwtPath"/>.</param>
/// <param name="mount">The auth mount path. Default <c>kubernetes</c>.</param>
public sealed class KubernetesAuth(
    string role,
    string jwtPath = KubernetesAuth.DefaultJwtPath,
    string mount = "kubernetes") : VaultAuthMethod
{
    /// <summary>The standard location of the service account token inside a pod.</summary>
    public const string DefaultJwtPath = "/var/run/secrets/kubernetes.io/serviceaccount/token";

    /// <inheritdoc />
    public override async Task<VaultToken> LoginAsync(HttpClient http, CancellationToken ct)
    {
        if (!File.Exists(jwtPath))
            throw new FileNotFoundException(
                $"Service account JWT not found at '{jwtPath}'. Is this app running inside a pod?", jwtPath);

        var jwt = (await File.ReadAllTextAsync(jwtPath, ct).ConfigureAwait(false)).Trim();
        return await PostLoginAsync(http, mount, new { role, jwt }, "Kubernetes", ct).ConfigureAwait(false);
    }
}
