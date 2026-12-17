namespace VaultRef;

/// <summary>
/// Optional detection of secret changes. It is <b>disabled by default</b>: without it VaultRef makes no periodic
/// requests and secrets are only reloaded on demand (see <see cref="VaultRefreshExtensions.RefreshVaultAsync"/>).
/// </summary>
/// <remarks>
/// When enabled, one poller per process asks Vault only for each secret's <i>version</i> (metadata, no values) and
/// reloads configuration only when a version changed. Requests are spread with jitter, and failures back off
/// exponentially while the last known good values keep being served.
/// </remarks>
public sealed class VaultPollingOptions
{
    /// <summary>The smallest accepted <see cref="Interval"/> (15 seconds), to avoid accidental hammering of Vault.</summary>
    public static readonly TimeSpan MinimumInterval = TimeSpan.FromSeconds(15);

    /// <summary>Turns polling on. Default false.</summary>
    public bool Enabled { get; init; }

    /// <summary>Time between checks. Default 60 seconds; must be at least <see cref="MinimumInterval"/>.</summary>
    public TimeSpan Interval { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>Random variation applied to each wait, e.g. 0.3 means ±30%, so instances do not poll in lockstep. Default 0.3.</summary>
    public double Jitter { get; init; } = 0.3;

    /// <summary>Upper bound of the exponential backoff applied after failures or HTTP 429. Default 10 minutes.</summary>
    public TimeSpan MaxBackoff { get; init; } = TimeSpan.FromMinutes(10);

    /// <summary>Throws if the settings are invalid. Does nothing when polling is disabled.</summary>
    /// <exception cref="ArgumentOutOfRangeException">A value is outside its allowed range.</exception>
    public void Validate()
    {
        if (!Enabled) return;
        if (Interval < MinimumInterval)
            throw new ArgumentOutOfRangeException(nameof(Interval),
                $"Minimum polling interval is {MinimumInterval.TotalSeconds:0}s (got {Interval.TotalSeconds:0}s).");
        if (Jitter is < 0 or > 1) throw new ArgumentOutOfRangeException(nameof(Jitter), "Jitter must be between 0 and 1.");
        if (MaxBackoff < Interval) throw new ArgumentOutOfRangeException(nameof(MaxBackoff), "MaxBackoff must be >= Interval.");
    }
}
