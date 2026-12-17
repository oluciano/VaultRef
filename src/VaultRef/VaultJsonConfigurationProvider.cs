using System.Text.Json;
using Microsoft.Extensions.Configuration;

namespace VaultRef;

/// <summary>
/// Configuration source for a JSON file (same shape as <c>appsettings.json</c>) whose values may be
/// references to Vault secrets. Internal: applications use <c>AddVault()</c> or <c>AddVaultJsonFile()</c>.
/// </summary>
internal sealed class VaultJsonConfigurationSource : IConfigurationSource
{
    /// <summary>Full path of the JSON file.</summary>
    public required string Path { get; init; }

    /// <summary>If true, a missing file is ignored instead of throwing.</summary>
    public bool Optional { get; init; }

    /// <summary>Where secrets are read from.</summary>
    public required ISecretStore Store { get; init; }

    /// <summary>When set, the provider registers itself so polling can reload it.</summary>
    public VaultRefreshCoordinator? Coordinator { get; init; }

    /// <inheritdoc />
    public IConfigurationProvider Build(IConfigurationBuilder builder) => new VaultJsonConfigurationProvider(this);
}

/// <summary>
/// Loads a JSON file and resolves secret references <i>before</i> configuration binding, so options classes see
/// plain strings. A property is a reference when it is <c>"vault:path#key"</c> or
/// <c>{ "from": "vault:path", "key": "field" }</c> (see <see cref="VaultReference"/>).
/// </summary>
internal sealed class VaultJsonConfigurationProvider : ConfigurationProvider, IDisposable
{
    /// <summary>
    /// Minimum time between two on-demand reloads of the same source (5 seconds), so a persistent failure
    /// cannot turn into a storm of reads against Vault.
    /// </summary>
    public static readonly TimeSpan RefreshCooldown = TimeSpan.FromSeconds(5);

    private readonly VaultJsonConfigurationSource _source;
    private long _lastRefreshTicks;

    /// <summary>Creates the provider and registers it with the source's coordinator, if any.</summary>
    /// <param name="source">The source that describes the file and the secret store.</param>
    public VaultJsonConfigurationProvider(VaultJsonConfigurationSource source)
    {
        _source = source;
        source.Coordinator?.Register(this);
    }

    /// <summary>Unregisters from the polling coordinator.</summary>
    public void Dispose() => _source.Coordinator?.Unregister(this);

    /// <summary>
    /// References found by the last load, keyed by configuration key. Holds only paths and field names,
    /// never secret values.
    /// </summary>
    public IReadOnlyDictionary<string, VaultReference> References { get; private set; } =
        new Dictionary<string, VaultReference>();

    /// <summary>Reads the file and resolves every secret reference.</summary>
    /// <exception cref="FileNotFoundException">The file does not exist and the source is not optional.</exception>
    /// <exception cref="KeyNotFoundException">A referenced secret or field does not exist.</exception>
    public override void Load()
    {
        var (data, refs) = LoadCore();
        References = refs;
        Data = data;
    }

    /// <summary>
    /// Drops cached secrets, re-reads the file and the secrets, and notifies change listeners if the result differs.
    /// If Vault fails, the previous values are kept and the exception is thrown.
    /// </summary>
    /// <param name="ignoreCooldown">Skip the <see cref="RefreshCooldown"/> check (used by polling).</param>
    /// <returns>False if skipped because of the cooldown; otherwise true.</returns>
    public Task<bool> RefreshAsync(bool ignoreCooldown = false)
    {
        var now = Environment.TickCount64;
        var last = Interlocked.Read(ref _lastRefreshTicks);
        if (!ignoreCooldown && last != 0 && now - last < RefreshCooldown.TotalMilliseconds)
            return Task.FromResult(false);
        Interlocked.Exchange(ref _lastRefreshTicks, now);

        if (_source.Store is IRefreshableSecretStore refreshable)
            foreach (var path in References.Values.Select(r => r.Path).Distinct()) refreshable.Invalidate(path);

        var (data, refs) = LoadCore(); // throws without touching Data if Vault fails
        var changed = !SameContent(Data, data);
        References = refs;
        Data = data;
        if (changed) OnReload(); // only notify listeners when something really changed
        return Task.FromResult(true);
    }

    private static bool SameContent(IDictionary<string, string?> a, IDictionary<string, string?> b)
        => a.Count == b.Count && a.All(kv => b.TryGetValue(kv.Key, out var v) && string.Equals(kv.Value, v, StringComparison.Ordinal));

    internal IEnumerable<string> SecretPaths => References.Values.Select(r => r.Path).Distinct();

    private (Dictionary<string, string?> Data, Dictionary<string, VaultReference> Refs) LoadCore()
    {
        if (!File.Exists(_source.Path))
        {
            if (_source.Optional)
                return (new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase),
                        new Dictionary<string, VaultReference>(StringComparer.OrdinalIgnoreCase));
            throw new FileNotFoundException($"Configuration file not found: {_source.Path}", _source.Path);
        }

        using var doc = JsonDocument.Parse(File.ReadAllBytes(_source.Path),
            new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });

        var data = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        var refs = new Dictionary<string, VaultReference>(StringComparer.OrdinalIgnoreCase);
        Flatten(doc.RootElement, "", data, refs);

        // Resolve each path once: several fields of the same secret cost a single read.
        var byPath = refs.GroupBy(r => r.Value.Path).ToDictionary(g => g.Key, g => g.ToList());
        foreach (var (path, items) in byPath)
        {
            var secret = _source.Store.GetAsync(path).GetAwaiter().GetResult();
            foreach (var (configKey, reference) in items)
            {
                data[configKey] = secret.TryGetValue(reference.Key, out var value)
                    ? value
                    : throw new KeyNotFoundException(
                        $"Field '{reference.Key}' does not exist in secret '{path}' (used by '{configKey}').");
            }
        }

        return (data, refs);
    }

    private static void Flatten(JsonElement el, string prefix,
        Dictionary<string, string?> data, Dictionary<string, VaultReference> refs)
    {
        if (VaultReference.TryParse(el, out var reference) && reference is not null)
        {
            refs[prefix] = reference;
            data[prefix] = null; // filled in after resolution
            return;
        }

        switch (el.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var p in el.EnumerateObject())
                    Flatten(p.Value, prefix.Length == 0 ? p.Name : $"{prefix}{ConfigurationPath.KeyDelimiter}{p.Name}", data, refs);
                break;
            case JsonValueKind.Array:
                var i = 0;
                foreach (var item in el.EnumerateArray())
                    Flatten(item, $"{prefix}{ConfigurationPath.KeyDelimiter}{i++}", data, refs);
                break;
            case JsonValueKind.Null:
                data[prefix] = null;
                break;
            case JsonValueKind.String:
                data[prefix] = el.GetString();
                break;
            default:
                data[prefix] = el.GetRawText();
                break;
        }
    }
}
