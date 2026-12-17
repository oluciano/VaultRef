using Microsoft.Extensions.Configuration;

namespace VaultRef;

/// <summary>
/// Entry points for adding Vault-backed configuration to a <see cref="IConfigurationBuilder"/>.
/// In most applications the whole setup is one line: <c>builder.Configuration.AddVault();</c>
/// </summary>
public static class VaultConfigurationExtensions
{
    /// <summary>Adds one JSON file whose values may reference Vault secrets, using the given store.</summary>
    /// <param name="builder">The configuration builder.</param>
    /// <param name="path">Path of the JSON file.</param>
    /// <param name="store">Where secrets are read from.</param>
    /// <param name="optional">If true, a missing file is ignored.</param>
    public static IConfigurationBuilder AddVaultJsonFile(
        this IConfigurationBuilder builder, string path, ISecretStore store, bool optional = false)
        => builder.Add(new VaultJsonConfigurationSource { Path = Path.GetFullPath(path), Store = store, Optional = optional });

    /// <summary>Adds one JSON file whose values may reference Vault secrets, connecting with explicit options.</summary>
    /// <param name="builder">The configuration builder.</param>
    /// <param name="path">Path of the JSON file.</param>
    /// <param name="options">Vault connection settings.</param>
    /// <param name="optional">If true, a missing file is ignored.</param>
    public static IConfigurationBuilder AddVaultJsonFile(
        this IConfigurationBuilder builder, string path, VaultOptions options, bool optional = false)
        => builder.AddVaultJsonFile(path, new VaultSecretStore(options), optional);

    /// <summary>Adds one JSON file and reads the Vault connection from its own <c>Vault</c> section.</summary>
    /// <param name="builder">The configuration builder.</param>
    /// <param name="path">Path of the JSON file.</param>
    /// <param name="optional">If true, a missing file is ignored.</param>
    public static IConfigurationBuilder AddVaultJsonFile(
        this IConfigurationBuilder builder, string path, bool optional = false)
        => builder.AddVaultJsonFile(path, VaultSettings.Load(Path.GetFullPath(path)), optional);

    /// <summary>
    /// The automatic setup. Adds <c>appsettings.json</c> (required) and <c>appsettings.{Environment}.json</c>
    /// (optional, overrides the first) from the application folder, resolves <c>vault:</c> references in both,
    /// and reads the Vault connection from the <c>Vault</c> section (the environment file wins if it has one).
    /// The environment comes from <c>DOTNET_ENVIRONMENT</c>, then <c>ASPNETCORE_ENVIRONMENT</c>, then <c>Production</c>.
    /// </summary>
    /// <example>
    /// <code>
    /// builder.Configuration.AddVault();                       // everything automatic
    ///
    /// builder.Configuration.AddVault(o =>                     // customised
    /// {
    ///     o.Environment = "Staging";
    ///     o.OnPollingFailed = ex => logger.LogWarning(ex, "Vault polling failed");
    /// });
    /// </code>
    /// </example>
    /// <param name="builder">The configuration builder.</param>
    /// <param name="configure">Optional customisation.</param>
    /// <exception cref="InvalidOperationException">No <c>Vault</c> section was found and no explicit options were given.</exception>
    public static IConfigurationBuilder AddVault(
        this IConfigurationBuilder builder, Action<VaultAutoOptions>? configure = null)
    {
        var o = new VaultAutoOptions();
        configure?.Invoke(o);

        var dir = o.Directory ?? AppContext.BaseDirectory;
        var env = o.Environment
                  ?? Environment.GetEnvironmentVariable("DOTNET_ENVIRONMENT")
                  ?? Environment.GetEnvironmentVariable("ASPNETCORE_ENVIRONMENT")
                  ?? "Production";

        var basePath = Path.Combine(dir, o.FileName + ".json");
        var envPath = Path.Combine(dir, $"{o.FileName}.{env}.json");

        // The connection comes from the environment file if it defines "Vault", otherwise from the base file.
        var options = o.Options
                      ?? (VaultSettings.HasSection(envPath) ? VaultSettings.Load(envPath)
                          : VaultSettings.HasSection(basePath) ? VaultSettings.Load(basePath)
                          : throw new InvalidOperationException(
                              $"Section \"{VaultSettings.SectionName}\" not found in '{basePath}' or '{envPath}'."));

        var store = o.Store ?? new VaultSecretStore(options);

        // Polling is optional (off by default) and needs a store that can report versions.
        VaultRefreshCoordinator? coordinator = null;
        if (options.Polling.Enabled)
        {
            coordinator = store is IRefreshableSecretStore r
                ? new VaultRefreshCoordinator(r, options.Polling)
                : throw new InvalidOperationException("Polling requires an ISecretStore that implements IRefreshableSecretStore.");
        }

        builder.Add(new VaultJsonConfigurationSource { Path = Path.GetFullPath(basePath), Store = store, Optional = o.Optional, Coordinator = coordinator });
        builder.Add(new VaultJsonConfigurationSource { Path = Path.GetFullPath(envPath), Store = store, Optional = true, Coordinator = coordinator });
        if (coordinator is not null && o.OnPollingFailed is { } onFailed) coordinator.Failed += onFailed;
        coordinator?.Start();
        return builder;
    }
}

/// <summary>Customisation for <see cref="VaultConfigurationExtensions.AddVault"/>. Every property is optional.</summary>
public sealed class VaultAutoOptions
{
    /// <summary>Base file name without extension. Default <c>appsettings</c>.</summary>
    public string FileName { get; set; } = "appsettings";

    /// <summary>Folder containing the files. Default: the application's base directory.</summary>
    public string? Directory { get; set; }

    /// <summary>Forces the environment name (e.g. <c>Staging</c>) instead of reading the environment variables.</summary>
    public string? Environment { get; set; }

    /// <summary>If true, a missing base file is ignored instead of throwing.</summary>
    public bool Optional { get; set; }

    /// <summary>Use these options and ignore the <c>Vault</c> section of the files.</summary>
    public VaultOptions? Options { get; set; }

    /// <summary>Called when a polling cycle fails (for logging or metrics). Polling continues with the last good values.</summary>
    public Action<Exception>? OnPollingFailed { get; set; }

    /// <summary>Replaces the secret store (tests, or a non-Vault backend).</summary>
    public ISecretStore? Store { get; set; }
}
