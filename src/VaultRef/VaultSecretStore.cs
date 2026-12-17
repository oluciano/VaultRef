using System.Net;
using System.Text.Json;

namespace VaultRef;

/// <summary>Connection settings for <see cref="VaultSecretStore"/>.</summary>
public sealed class VaultOptions
{
    /// <summary>Base address of the Vault / OpenBao server, e.g. <c>https://vault.example.com:8200</c>.</summary>
    public required Uri Address { get; init; }

    /// <summary>How the application authenticates. See <see cref="AppRoleAuth"/> and <see cref="KubernetesAuth"/>.</summary>
    public required VaultAuthMethod Auth { get; init; }

    /// <summary>Mount path of the KV version 2 secrets engine. Default <c>secret</c>.</summary>
    public string Mount { get; init; } = "secret";

    /// <summary>How long a secret read is served from memory before Vault is asked again. Default 5 minutes.</summary>
    public TimeSpan CacheTtl { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>How long before expiry the token is renewed (by logging in again). Default 30 seconds.</summary>
    public TimeSpan TokenRenewMargin { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Optional polling for secret changes. Disabled by default: no periodic requests are made.</summary>
    public VaultPollingOptions Polling { get; init; } = new();
}

/// <summary>
/// <see cref="ISecretStore"/> for the HTTP API of HashiCorp Vault and OpenBao (KV version 2).
/// Handles login, token renewal, a single re-login when a token is revoked early, and an in-memory cache.
/// </summary>
public sealed class VaultSecretStore : IRefreshableSecretStore
{
    private readonly HttpClient _http;
    private readonly VaultOptions _options;
    private readonly Dictionary<string, (DateTimeOffset At, IReadOnlyDictionary<string, string> Data)> _cache = new();
    private readonly Dictionary<string, int> _versions = new();
    private readonly object _lock = new();
    private readonly SemaphoreSlim _loginGate = new(1, 1);
    private VaultToken? _token;

    /// <summary>Creates a store.</summary>
    /// <param name="options">Connection settings.</param>
    /// <param name="http">Optional <see cref="HttpClient"/> (for custom TLS or tests). Its base address is set when missing.</param>
    public VaultSecretStore(VaultOptions options, HttpClient? http = null)
    {
        _options = options;
        _http = http ?? new HttpClient();
        _http.BaseAddress ??= options.Address;
    }

    /// <inheritdoc />
    public async Task<IReadOnlyDictionary<string, string>> GetAsync(string path, CancellationToken ct = default)
    {
        lock (_lock)
        {
            if (_cache.TryGetValue(path, out var hit) && DateTimeOffset.UtcNow - hit.At < _options.CacheTtl)
                return hit.Data;
        }

        var resp = await SendAsync(path, ct).ConfigureAwait(false);
        if (resp.StatusCode == HttpStatusCode.Forbidden)
        {
            // The token may have been revoked before its expiry: log in again and retry once.
            resp.Dispose();
            await EnsureTokenAsync(forceRelogin: true, ct).ConfigureAwait(false);
            resp = await SendAsync(path, ct).ConfigureAwait(false);
        }

        using (resp)
        {
            if (resp.StatusCode == HttpStatusCode.NotFound)
                throw new KeyNotFoundException($"Secret not found in Vault: '{path}'.");
            if (resp.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized)
                throw new UnauthorizedAccessException($"Permission denied reading '{path}' in Vault ({(int)resp.StatusCode}).");
            resp.EnsureSuccessStatusCode();

            await using var stream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);

            var data = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var p in doc.RootElement.GetProperty("data").GetProperty("data").EnumerateObject())
                data[p.Name] = p.Value.ValueKind == JsonValueKind.String ? p.Value.GetString()! : p.Value.GetRawText();

            lock (_lock)
            {
                _cache[path] = (DateTimeOffset.UtcNow, data);
                if (doc.RootElement.GetProperty("data").TryGetProperty("metadata", out var meta)
                    && meta.TryGetProperty("version", out var ver) && ver.TryGetInt32(out var v))
                    _versions[path] = v;
            }
            return data;
        }
    }

    /// <inheritdoc />
    public void Invalidate(string? path = null)
    {
        lock (_lock)
        {
            if (path is null) _cache.Clear(); else _cache.Remove(path);
        }
    }

    /// <inheritdoc />
    public int? CachedVersion(string path)
    {
        lock (_lock) return _versions.TryGetValue(path, out var v) ? v : null;
    }

    /// <inheritdoc />
    /// <exception cref="UnauthorizedAccessException">
    /// The policy does not allow <c>read</c> on <c>{mount}/metadata/{path}</c> (required for polling, in addition to <c>{mount}/data/{path}</c>).
    /// </exception>
    public async Task<int?> ProbeVersionAsync(string path, CancellationToken ct = default)
    {
        using var resp = await SendAsync(path, ct, "metadata").ConfigureAwait(false);
        if (resp.StatusCode == HttpStatusCode.NotFound) return null;
        if (resp.StatusCode == HttpStatusCode.TooManyRequests)
            throw new HttpRequestException("Vault rate-limited the request (429).", null, resp.StatusCode);
        if (resp.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized)
            throw new UnauthorizedAccessException(
                $"Permission denied reading the metadata of '{path}' ({(int)resp.StatusCode}). " +
                $"Polling checks the version at '{_options.Mount}/metadata/...': the policy needs 'read' on that path in addition to '{_options.Mount}/data/...'.");
        resp.EnsureSuccessStatusCode();

        using var doc = await JsonDocument.ParseAsync(
            await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false), cancellationToken: ct).ConfigureAwait(false);
        return doc.RootElement.GetProperty("data").GetProperty("current_version").GetInt32();
    }

    private async Task<HttpResponseMessage> SendAsync(string path, CancellationToken ct, string kind = "data")
    {
        var token = await EnsureTokenAsync(forceRelogin: false, ct).ConfigureAwait(false);
        using var req = new HttpRequestMessage(HttpMethod.Get, $"v1/{_options.Mount}/{kind}/{path}");
        req.Headers.Add("X-Vault-Token", token.Value);
        return await _http.SendAsync(req, ct).ConfigureAwait(false);
    }

    private async Task<VaultToken> EnsureTokenAsync(bool forceRelogin, CancellationToken ct)
    {
        var current = _token;
        if (!forceRelogin && IsValid(current)) return current!;

        await _loginGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            // Another caller may have logged in while we waited.
            if (!forceRelogin && IsValid(_token)) return _token!;
            if (forceRelogin && !ReferenceEquals(_token, current) && IsValid(_token)) return _token!;

            _token = await _options.Auth.LoginAsync(_http, ct).ConfigureAwait(false);
            return _token;
        }
        finally { _loginGate.Release(); }
    }

    private bool IsValid(VaultToken? t)
        => t is not null && (t.ExpiresAt is null || t.ExpiresAt - _options.TokenRenewMargin > DateTimeOffset.UtcNow);
}
