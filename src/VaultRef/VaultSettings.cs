using System.Text.Json;

namespace VaultRef;

/// <summary>
/// Reads the <c>"Vault"</c> section of the application's own configuration file and turns it into
/// <see cref="VaultOptions"/>. Secrets are never accepted as literals in the file: only the <i>name</i> of an
/// environment variable (<c>…Env</c>) or the <i>path</i> of a mounted file (<c>…File</c>).
/// </summary>
/// <example>
/// <code>
/// "Vault": {
///   "Address": "https://vault.example.com:8200",
///   "Mount": "secret",
///   "Auth": { "Method": "AppRole", "RoleId": "…", "SecretIdEnv": "VAULT_SECRET_ID" },
///   "Polling": { "Enabled": true, "IntervalSeconds": 60, "JitterPercent": 30, "MaxBackoffSeconds": 600 }
/// }
/// </code>
/// For Kubernetes: <c>"Auth": { "Method": "Kubernetes", "Role": "my-app" }</c>.
/// </example>
public static class VaultSettings
{
    /// <summary>Name of the configuration section: <c>Vault</c>.</summary>
    public const string SectionName = "Vault";

    /// <summary>True if the file exists and contains a <c>Vault</c> section.</summary>
    /// <param name="jsonPath">Path of a JSON file.</param>
    public static bool HasSection(string jsonPath)
    {
        if (!File.Exists(jsonPath)) return false;
        using var doc = JsonDocument.Parse(File.ReadAllBytes(jsonPath),
            new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
        return doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty(SectionName, out _);
    }

    /// <summary>Builds <see cref="VaultOptions"/> from the <c>Vault</c> section of a JSON file.</summary>
    /// <param name="jsonPath">Path of the JSON file.</param>
    /// <param name="env">Environment variable lookup; defaults to the process environment (override in tests).</param>
    /// <exception cref="InvalidOperationException">
    /// The section or a required property is missing, the method is unknown, a secret is written literally in the file,
    /// or a referenced environment variable is not set.
    /// </exception>
    public static VaultOptions Load(string jsonPath, Func<string, string?>? env = null)
    {
        env ??= Environment.GetEnvironmentVariable;
        using var doc = JsonDocument.Parse(File.ReadAllBytes(jsonPath),
            new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });

        if (!doc.RootElement.TryGetProperty(SectionName, out var vault) || vault.ValueKind != JsonValueKind.Object)
            throw new InvalidOperationException($"Section \"{SectionName}\" not found in '{jsonPath}'.");

        var address = Str(vault, "Address") ?? throw new InvalidOperationException("Vault:Address is required.");
        var auth = vault.TryGetProperty("Auth", out var a) && a.ValueKind == JsonValueKind.Object
            ? a : throw new InvalidOperationException("Vault:Auth is required.");

        // Defence: a literal secret in the file is an error, not a warning.
        foreach (var forbidden in new[] { "SecretId", "Token", "Jwt" })
            if (auth.TryGetProperty(forbidden, out _))
                throw new InvalidOperationException(
                    $"Vault:Auth:{forbidden} must not be stored in the file. Use {forbidden}Env (environment variable) or {forbidden}File (mounted file).");

        var method = (Str(auth, "Method") ?? throw new InvalidOperationException("Vault:Auth:Method is required."))
            .ToLowerInvariant();

        VaultAuthMethod authMethod = method switch
        {
            "approle" => new AppRoleAuth(
                Str(auth, "RoleId") ?? throw new InvalidOperationException("Vault:Auth:RoleId is required for AppRole."),
                Secret(auth, "SecretId", env),
                Str(auth, "Mount") ?? "approle"),
            "kubernetes" => new KubernetesAuth(
                Str(auth, "Role") ?? throw new InvalidOperationException("Vault:Auth:Role is required for Kubernetes."),
                Str(auth, "JwtPath") ?? KubernetesAuth.DefaultJwtPath,
                Str(auth, "Mount") ?? "kubernetes"),
            "token" => new TokenAuth(Secret(auth, "Token", env)),
            _ => throw new InvalidOperationException($"Vault:Auth:Method '{method}' is unknown (use approle, kubernetes or token)."),
        };

        return new VaultOptions
        {
            Address = new Uri(address),
            Auth = authMethod,
            Mount = Str(vault, "Mount") ?? "secret",
            Polling = ReadPolling(vault),
        };
    }

    private static VaultPollingOptions ReadPolling(JsonElement vault)
    {
        if (!vault.TryGetProperty("Polling", out var p) || p.ValueKind != JsonValueKind.Object) return new VaultPollingOptions();

        double Num(string name, double fallback) =>
            p.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetDouble() : fallback;

        var o = new VaultPollingOptions
        {
            Enabled = p.TryGetProperty("Enabled", out var e) && e.ValueKind == JsonValueKind.True,
            Interval = TimeSpan.FromSeconds(Num("IntervalSeconds", 60)),
            Jitter = Num("JitterPercent", 30) / 100.0,
            MaxBackoff = TimeSpan.FromSeconds(Num("MaxBackoffSeconds", 600)),
        };
        o.Validate();
        return o;
    }

    private static string? Str(JsonElement o, string name)
        => o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static string Secret(JsonElement auth, string name, Func<string, string?> env)
    {
        if (Str(auth, name + "Env") is { } envName)
            return env(envName) is { Length: > 0 } v ? v
                : throw new InvalidOperationException($"Environment variable '{envName}' (Vault:Auth:{name}Env) is not set.");

        if (Str(auth, name + "File") is { } file)
            return File.Exists(file) ? File.ReadAllText(file).Trim()
                : throw new FileNotFoundException($"File '{file}' (Vault:Auth:{name}File) not found.", file);

        throw new InvalidOperationException($"Set Vault:Auth:{name}Env or Vault:Auth:{name}File.");
    }
}
