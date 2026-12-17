using System.Text.Json;

namespace VaultRef;

/// <summary>
/// A pointer to one field of a secret. It never contains the secret value itself.
/// </summary>
/// <remarks>
/// Two JSON forms are recognised inside a configuration file:
/// <list type="bullet">
/// <item><description>Short form: <c>"vault:services_account/svc-customer#password"</c></description></item>
/// <item><description>Object form: <c>{ "from": "vault:services_account/svc-customer", "key": "password" }</c></description></item>
/// </list>
/// An object is only treated as a reference when it has exactly the properties <c>from</c> and <c>key</c>;
/// anything else is an ordinary configuration section.
/// </remarks>
/// <param name="Path">Secret path relative to the KV mount, without leading or trailing slashes.</param>
/// <param name="Key">Field inside the secret.</param>
public sealed record VaultReference(string Path, string Key)
{
    /// <summary>The prefix that marks a string as a secret reference (<c>vault:</c>).</summary>
    public const string Prefix = "vault:";

    /// <summary>Tries to parse the short form <c>vault:path/to/secret#field</c>.</summary>
    /// <param name="text">The text to parse; may be null.</param>
    /// <param name="reference">The parsed reference when the method returns true.</param>
    /// <returns>True if <paramref name="text"/> is a valid short-form reference.</returns>
    public static bool TryParse(string? text, out VaultReference? reference)
    {
        reference = null;
        if (text is null || !text.StartsWith(Prefix, StringComparison.Ordinal)) return false;

        var body = text[Prefix.Length..];
        var hash = body.LastIndexOf('#');
        if (hash <= 0 || hash == body.Length - 1) return false;

        reference = new VaultReference(body[..hash].Trim('/'), body[(hash + 1)..]);
        return true;
    }

    /// <summary>Tries to parse a JSON element in short form (string) or object form (<c>from</c> + <c>key</c>).</summary>
    /// <param name="element">The JSON value to inspect.</param>
    /// <param name="reference">The parsed reference when the method returns true.</param>
    /// <returns>True if the element is a reference.</returns>
    public static bool TryParse(JsonElement element, out VaultReference? reference)
    {
        reference = null;
        if (element.ValueKind == JsonValueKind.String) return TryParse(element.GetString(), out reference);
        if (element.ValueKind != JsonValueKind.Object) return false;

        // Only a reference when it has exactly "from" and "key"; anything else is a normal section.
        string? from = null, key = null;
        foreach (var p in element.EnumerateObject())
        {
            if (p.NameEquals("from") && p.Value.ValueKind == JsonValueKind.String) from = p.Value.GetString();
            else if (p.NameEquals("key") && p.Value.ValueKind == JsonValueKind.String) key = p.Value.GetString();
            else return false;
        }
        if (from is null || key is null || !from.StartsWith(Prefix, StringComparison.Ordinal)) return false;

        reference = new VaultReference(from[Prefix.Length..].Trim('/'), key);
        return true;
    }

    /// <summary>Returns the short form, e.g. <c>vault:path/to/secret#field</c>.</summary>
    public override string ToString() => $"{Prefix}{Path}#{Key}";
}
