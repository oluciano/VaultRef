using Microsoft.Extensions.Configuration;

namespace VaultRef;

/// <summary>On-demand reload of Vault-backed configuration. No polling involved.</summary>
public static class VaultRefreshExtensions
{
    /// <summary>
    /// Re-reads every Vault-backed configuration source now and notifies listeners (<c>IOptionsMonitor</c>,
    /// <c>IChangeToken</c>) if any value actually changed. Call it when a connection fails because of a credential,
    /// for example after someone rotated a password.
    /// </summary>
    /// <remarks>
    /// Reloading configuration does not reconnect anything: clients that are already connected (Kafka producers,
    /// database pools) keep the old credential until your code recreates them. If Vault is unreachable the previous
    /// values stay in place and the error is thrown. At most one reload happens every 5 seconds per source,
    /// so a persistent failure cannot flood Vault.
    /// </remarks>
    /// <param name="root">The built configuration.</param>
    /// <returns>True if at least one source was reloaded; false if all were inside the cooldown window.</returns>
    public static async Task<bool> RefreshVaultAsync(this IConfigurationRoot root)
    {
        var refreshed = false;
        foreach (var p in root.Providers.OfType<VaultJsonConfigurationProvider>())
            refreshed |= await p.RefreshAsync().ConfigureAwait(false);
        return refreshed;
    }

    /// <summary>
    /// Runs <paramref name="action"/>; if it fails with an exception recognised by <paramref name="isAuthFailure"/>,
    /// reloads the secrets and runs it <b>once more</b>. The action must re-read the configuration (for example
    /// by recreating the client) for the retry to use the new value.
    /// </summary>
    /// <example>
    /// <code>
    /// var producer = await config.WithRefreshOnAuthFailureAsync(
    ///     ex => ex is KafkaException { Error.Code: ErrorCode.SaslAuthenticationFailed },
    ///     () => ConnectAsync(config));
    /// </code>
    /// </example>
    /// <typeparam name="T">Result type of the action.</typeparam>
    /// <param name="root">The built configuration.</param>
    /// <param name="isAuthFailure">Decides whether an exception means "the credential is wrong". You know your client's exception types.</param>
    /// <param name="action">The operation to run.</param>
    public static async Task<T> WithRefreshOnAuthFailureAsync<T>(
        this IConfigurationRoot root, Func<Exception, bool> isAuthFailure, Func<Task<T>> action)
    {
        try { return await action().ConfigureAwait(false); }
        catch (Exception ex) when (isAuthFailure(ex))
        {
            if (!await root.RefreshVaultAsync().ConfigureAwait(false)) throw;
            return await action().ConfigureAwait(false);
        }
    }
}
