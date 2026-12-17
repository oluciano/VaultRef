namespace VaultRef;

/// <summary>
/// Abstraction over a secret backend. VaultRef ships an implementation for HashiCorp Vault / OpenBao
/// (<see cref="VaultSecretStore"/>); implement this interface to plug in another backend
/// (Azure Key Vault, AWS Secrets Manager, ...) or a fake for tests.
/// </summary>
public interface ISecretStore
{
    /// <summary>Reads every field of the secret stored at <paramref name="path"/>.</summary>
    /// <param name="path">Secret path relative to the KV mount, e.g. <c>services_account/svc-customer</c>.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The secret's fields (name to value).</returns>
    /// <exception cref="KeyNotFoundException">The secret does not exist.</exception>
    /// <exception cref="UnauthorizedAccessException">The identity is not allowed to read the secret.</exception>
    Task<IReadOnlyDictionary<string, string>> GetAsync(string path, CancellationToken ct = default);
}
