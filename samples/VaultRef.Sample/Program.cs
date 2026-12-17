using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Primitives;
using VaultRef;

// AddVault(): appsettings.json + appsettings.{Environment}.json, Vault connection read from the "Vault" section.
var config = new ConfigurationBuilder()
    .AddVault(o => o.OnPollingFailed = ex => Console.WriteLine($"[polling] failed: {ex.Message}"))
    .Build();

var kafka = config.GetSection("Kafka").Get<KafkaOptions>()!;

Console.WriteLine($"BootstrapServers: {kafka.BootstrapServers}");
Console.WriteLine($"Topic:            {kafka.Topic}");
Console.WriteLine($"GroupId:          {kafka.GroupId}");
Console.WriteLine($"SaslUsername:     {kafka.SaslUsername}");
Console.WriteLine($"SaslPassword:     {new string('*', kafka.SaslPassword?.Length ?? 0)} ({kafka.SaslPassword?.Length} chars)");

// WATCH=1: keep running and report secret changes (enable polling in appsettings.Demo.json and set DOTNET_ENVIRONMENT=Demo).
if (Environment.GetEnvironmentVariable("WATCH") == "1")
{
    ChangeToken.OnChange(config.GetReloadToken, () =>
        Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] secret changed -> new password has {config["Kafka:SaslPassword"]!.Length} chars"));
    Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] watching for 50s...");
    await Task.Delay(TimeSpan.FromSeconds(50));
}

public sealed class KafkaOptions
{
    public string BootstrapServers { get; set; } = "";
    public string Topic { get; set; } = "";
    public string GroupId { get; set; } = "";
    public string? SaslUsername { get; set; }
    public string? SaslPassword { get; set; }
}
