namespace VaultRef;

/// <summary>
/// A <see cref="ISecretStore"/> that can drop its cache and report a secret's version without reading its value.
/// Required for reloading on demand and for polling.
/// </summary>
public interface IRefreshableSecretStore : ISecretStore
{
    /// <summary>Discards the cached value of one path, or of every path when <paramref name="path"/> is null.</summary>
    /// <param name="path">The secret path to forget, or null for all.</param>
    void Invalidate(string? path = null);

    /// <summary>The version seen the last time the secret was read, or null if it was never read.</summary>
    /// <param name="path">Secret path.</param>
    int? CachedVersion(string path);

    /// <summary>
    /// Asks the backend for the current version of the secret using metadata only; the secret value is not transferred.
    /// </summary>
    /// <param name="path">Secret path.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The current version, or null if the secret does not exist.</returns>
    Task<int?> ProbeVersionAsync(string path, CancellationToken ct = default);
}
