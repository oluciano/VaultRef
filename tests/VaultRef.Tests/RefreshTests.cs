using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Primitives;
using VaultRef;
using Xunit;

namespace VaultRef.Tests;

public class RefreshTests
{
    private sealed class MutableStore : IRefreshableSecretStore
    {
        public string Password = "v1"; public int Version = 1; public bool Down; public int Reads, Probes;
        private int? _seen;
        public Task<IReadOnlyDictionary<string, string>> GetAsync(string path, CancellationToken ct = default)
        {
            if (Down) throw new HttpRequestException("vault fora");
            Reads++; _seen = Version;
            return Task.FromResult<IReadOnlyDictionary<string, string>>(new Dictionary<string, string> { ["password"] = Password });
        }
        public void Invalidate(string? path = null) { }
        public int? CachedVersion(string path) => _seen;
        public Task<int?> ProbeVersionAsync(string path, CancellationToken ct = default)
        {
            Probes++;
            if (Down) throw new HttpRequestException("429");
            return Task.FromResult<int?>(Version);
        }
    }

    private static (IConfigurationRoot Root, MutableStore Store, VaultRefreshCoordinator? Coord) Build(
        VaultPollingOptions? polling = null)
    {
        var file = Path.GetTempFileName();
        File.WriteAllText(file, """{ "Db": { "Pw": "vault:a/b#password", "Host": "h" } }""");
        var store = new MutableStore();
        var coord = polling is null ? null : new VaultRefreshCoordinator(store, polling);
        var root = new ConfigurationBuilder()
            .Add(new VaultJsonConfigurationSource { Path = file, Store = store, Coordinator = coord })
            .Build();
        return (root, store, coord);
    }

    [Fact]
    public async Task Refresh_picks_up_new_value_and_fires_change_token()
    {
        var (root, store, _) = Build();
        var fired = 0;
        ChangeToken.OnChange(root.GetReloadToken, () => fired++);
        Assert.Equal("v1", root["Db:Pw"]);

        store.Password = "v2";
        Assert.True(await root.RefreshVaultAsync());

        Assert.Equal("v2", root["Db:Pw"]);
        Assert.Equal(1, fired);
    }

    [Fact]
    public async Task Refresh_without_real_change_does_not_notify_listeners()
    {
        var (root, _, _) = Build();
        var fired = 0;
        ChangeToken.OnChange(root.GetReloadToken, () => fired++);
        Assert.True(await root.RefreshVaultAsync()); // recarregou, mas nada mudou
        Assert.Equal(0, fired);
    }

    [Fact]
    public async Task Vault_down_keeps_last_known_good_and_surfaces_the_error()
    {
        var (root, store, _) = Build();
        store.Down = true;
        await Assert.ThrowsAsync<HttpRequestException>(() => root.RefreshVaultAsync());
        Assert.Equal("v1", root["Db:Pw"]);
        Assert.Equal("h", root["Db:Host"]);
    }

    [Fact]
    public async Task Refresh_has_a_cooldown_so_persistent_failures_do_not_storm_the_vault()
    {
        var (root, store, _) = Build();
        Assert.True(await root.RefreshVaultAsync());
        var reads = store.Reads;
        Assert.False(await root.RefreshVaultAsync());   // dentro dos 5s
        Assert.Equal(reads, store.Reads);
    }

    [Fact]
    public async Task Auth_failure_helper_refreshes_and_retries_once()
    {
        var (root, store, _) = Build();
        store.Password = "nova";
        var attempts = new List<string?>();

        var result = await root.WithRefreshOnAuthFailureAsync(
            ex => ex is InvalidOperationException,
            () =>
            {
                attempts.Add(root["Db:Pw"]);
                return root["Db:Pw"] == "nova" ? Task.FromResult("conectou") : throw new InvalidOperationException("senha errada");
            });

        Assert.Equal("conectou", result);
        Assert.Equal(new string?[] { "v1", "nova" }, attempts);
    }

    [Fact]
    public async Task Auth_failure_helper_does_not_swallow_other_errors_or_retry_forever()
    {
        var (root, _, _) = Build();
        await Assert.ThrowsAsync<ArgumentException>(() =>
            root.WithRefreshOnAuthFailureAsync<int>(ex => ex is InvalidOperationException, () => throw new ArgumentException("x")));

        var calls = 0;
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            root.WithRefreshOnAuthFailureAsync<int>(ex => ex is InvalidOperationException, () => { calls++; throw new InvalidOperationException(); }));
        Assert.Equal(2, calls); // 1 tentativa + 1 retry, nunca mais
    }

    [Fact]
    public async Task Tick_with_same_version_probes_but_does_not_reload()
    {
        var (_, store, coord) = Build(new VaultPollingOptions { Enabled = true });
        var reads = store.Reads;
        Assert.False(await coord!.TickAsync());
        Assert.Equal(1, store.Probes);
        Assert.Equal(reads, store.Reads); // não baixou o valor de novo
    }

    [Fact]
    public async Task Tick_with_new_version_reloads_and_notifies()
    {
        var (root, store, coord) = Build(new VaultPollingOptions { Enabled = true });
        var fired = 0;
        ChangeToken.OnChange(root.GetReloadToken, () => fired++);

        store.Password = "v2"; store.Version = 2;
        Assert.True(await coord!.TickAsync());

        Assert.Equal("v2", root["Db:Pw"]);
        Assert.Equal(1, fired);
        Assert.False(await coord.TickAsync()); // versão já conhecida: sem nova recarga
    }

    [Fact]
    public async Task Failures_back_off_exponentially_up_to_the_cap_and_recover()
    {
        var opt = new VaultPollingOptions { Enabled = true, Interval = TimeSpan.FromSeconds(60), Jitter = 0, MaxBackoff = TimeSpan.FromMinutes(5) };
        var (root, store, coord) = Build(opt);

        Assert.Equal(TimeSpan.FromSeconds(60), coord!.NextDelay());
        store.Down = true;
        await coord.TickAsync(); Assert.Equal(TimeSpan.FromSeconds(120), coord.NextDelay());
        await coord.TickAsync(); Assert.Equal(TimeSpan.FromSeconds(240), coord.NextDelay());
        await coord.TickAsync(); Assert.Equal(TimeSpan.FromMinutes(5), coord.NextDelay()); // teto
        await coord.TickAsync(); Assert.Equal(TimeSpan.FromMinutes(5), coord.NextDelay());

        Assert.Equal("v1", root["Db:Pw"]); // last-known-good durante a queda

        store.Down = false;
        await coord.TickAsync();
        Assert.Equal(0, coord.ConsecutiveFailures);
        Assert.Equal(TimeSpan.FromSeconds(60), coord.NextDelay());
    }

    [Fact]
    public async Task Polling_failures_are_reported_never_silent()
    {
        var (_, store, coord) = Build(new VaultPollingOptions { Enabled = true });
        var seen = new List<Exception>();
        coord!.Failed += seen.Add;
        coord.Failed += _ => throw new InvalidOperationException("handler ruim não derruba o poller");

        store.Down = true;
        await coord.TickAsync();

        Assert.Single(seen);
        Assert.Same(seen[0], coord.LastError);
        store.Down = false;
        await coord.TickAsync();
        Assert.Null(coord.LastError);
    }

    [Fact]
    public void Jitter_keeps_delay_within_bounds_and_actually_varies()
    {
        var (_, _, coord) = Build(new VaultPollingOptions { Enabled = true, Interval = TimeSpan.FromSeconds(100), Jitter = 0.3 });
        var delays = Enumerable.Range(0, 200).Select(_ => coord!.NextDelay().TotalSeconds).ToList();
        Assert.All(delays, d => Assert.InRange(d, 70, 130));
        Assert.True(delays.Distinct().Count() > 50);
    }

    [Fact]
    public void Interval_below_minimum_is_rejected()
    {
        var ex = Assert.Throws<ArgumentOutOfRangeException>(() =>
            new VaultPollingOptions { Enabled = true, Interval = TimeSpan.FromSeconds(1) }.Validate());
        Assert.Contains("15", ex.Message);
        new VaultPollingOptions { Enabled = false, Interval = TimeSpan.FromSeconds(1) }.Validate(); // desligado: não valida
    }
}
