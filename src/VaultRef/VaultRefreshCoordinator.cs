namespace VaultRef;

/// <summary>
/// Optional background poller, one per process. Each cycle it asks the secret store only for the
/// <i>version</i> of every secret in use and reloads the configuration sources only if a version changed.
/// Waits are jittered; failures back off exponentially and never stop the application, which keeps serving
/// the last known good values. Created for you by <c>AddVault()</c> when polling is enabled.
/// </summary>
internal sealed class VaultRefreshCoordinator : IDisposable
{
    private readonly IRefreshableSecretStore _store;
    private readonly VaultPollingOptions _options;
    private readonly List<VaultJsonConfigurationProvider> _providers = new();
    private readonly object _lock = new();
    private readonly Random _random = new();
    private CancellationTokenSource? _cts;
    private int _failures;

    /// <summary>Creates a coordinator.</summary>
    /// <param name="store">A store that can report secret versions.</param>
    /// <param name="options">Polling settings; validated here.</param>
    /// <exception cref="ArgumentOutOfRangeException">The polling settings are invalid.</exception>
    public VaultRefreshCoordinator(IRefreshableSecretStore store, VaultPollingOptions options)
    {
        options.Validate();
        _store = store;
        _options = options;
    }

    /// <summary>Consecutive failed cycles (0 means healthy). Useful for diagnostics and tests.</summary>
    public int ConsecutiveFailures => _failures;

    /// <summary>The error of the last cycle, or null if the last cycle succeeded.</summary>
    public Exception? LastError { get; private set; }

    /// <summary>
    /// Raised on every failed cycle so the application can log it or emit a metric. A handler that throws
    /// is ignored and never stops the poller.
    /// </summary>
    public event Action<Exception>? Failed;

    internal void Register(VaultJsonConfigurationProvider provider)
    {
        lock (_lock) _providers.Add(provider);
    }

    internal void Unregister(VaultJsonConfigurationProvider provider)
    {
        lock (_lock)
        {
            _providers.Remove(provider);
            if (_providers.Count == 0) Stop();
        }
    }

    /// <summary>Starts the background loop. Safe to call repeatedly; does nothing when polling is disabled.</summary>
    public void Start()
    {
        if (!_options.Enabled) return;
        lock (_lock)
        {
            if (_cts is not null) return;
            _cts = new CancellationTokenSource();
            _ = Task.Run(() => LoopAsync(_cts.Token));
        }
    }

    private void Stop()
    {
        _cts?.Cancel();
        _cts = null;
    }

    /// <summary>Stops the background loop.</summary>
    public void Dispose() { lock (_lock) Stop(); }

    /// <summary>The next wait: the interval with jitter, or an exponential backoff (capped) after failures.</summary>
    public TimeSpan NextDelay()
    {
        var baseDelay = _failures == 0
            ? _options.Interval
            : TimeSpan.FromTicks(Math.Min(
                _options.MaxBackoff.Ticks,
                _options.Interval.Ticks * (long)Math.Pow(2, Math.Min(_failures, 20))));

        var factor = 1 + (_random.NextDouble() * 2 - 1) * _options.Jitter;
        return TimeSpan.FromTicks((long)(baseDelay.Ticks * factor));
    }

    private async Task LoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(NextDelay(), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }

            await TickAsync(ct).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Runs one cycle: checks versions and reloads if any changed. Never throws; a failure increases the backoff
    /// and raises <see cref="Failed"/>.
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>True if a change was detected and the sources were reloaded.</returns>
    public async Task<bool> TickAsync(CancellationToken ct = default)
    {
        try
        {
            VaultJsonConfigurationProvider[] providers;
            lock (_lock) providers = _providers.ToArray();

            var changed = false;
            foreach (var path in providers.SelectMany(p => p.SecretPaths).Distinct())
            {
                var current = await _store.ProbeVersionAsync(path, ct).ConfigureAwait(false);
                var known = _store.CachedVersion(path);
                if (current is not null && known is not null && current != known) changed = true;
            }

            if (changed)
                foreach (var p in providers) await p.RefreshAsync(ignoreCooldown: true).ConfigureAwait(false);

            _failures = 0;
            LastError = null;
            return changed;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            // Vault down, HTTP 429, missing permission: keep the last good values and space out the next attempts.
            _failures++;
            LastError = ex;
            try { Failed?.Invoke(ex); } catch { /* a user handler must never kill the poller */ }
            return false;
        }
    }
}
