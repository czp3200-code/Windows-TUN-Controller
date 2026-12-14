namespace WindowsTunController.ProviderHost;

/// <summary>
/// Resolves a TLS client certificate thumbprint to an explicitly configured provider principal.
/// This is an identity mapping only; certificate chain validation remains the TLS handler's job.
/// </summary>
public sealed class ProviderClientIdentityMap
{
    private readonly IReadOnlyDictionary<string, string> _principals;

    private ProviderClientIdentityMap(IReadOnlyDictionary<string, string> principals)
    {
        _principals = principals;
    }

    public static ProviderClientIdentityMap Create(IEnumerable<KeyValuePair<string, string?>> mappings)
    {
        ArgumentNullException.ThrowIfNull(mappings);
        var principals = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var mapping in mappings)
        {
            var thumbprint = NormalizeThumbprint(mapping.Key);
            var principal = ValidatePrincipal(mapping.Value);
            if (!principals.TryAdd(thumbprint, principal))
            {
                throw new InvalidOperationException("Duplicate client certificate thumbprint mapping.");
            }
        }

        if (principals.Count == 0)
        {
            throw new InvalidOperationException("At least one explicit client certificate mapping is required.");
        }

        return new ProviderClientIdentityMap(principals);
    }

    public bool TryResolvePrincipal(string? thumbprint, out string principal)
    {
        principal = string.Empty;
        if (string.IsNullOrWhiteSpace(thumbprint))
        {
            return false;
        }

        string normalized;
        try
        {
            normalized = NormalizeThumbprint(thumbprint);
        }
        catch (ArgumentException)
        {
            return false;
        }

        return _principals.TryGetValue(normalized, out principal!);
    }

    public static string NormalizeThumbprint(string? thumbprint)
    {
        if (string.IsNullOrWhiteSpace(thumbprint))
        {
            throw new ArgumentException("Certificate thumbprint is required.", nameof(thumbprint));
        }

        var normalized = new string(thumbprint.Where(Uri.IsHexDigit).ToArray()).ToUpperInvariant();
        if (normalized.Length != 40 || normalized.Any(character => !Uri.IsHexDigit(character)))
        {
            throw new ArgumentException("Client certificate thumbprints must be exactly 40 hexadecimal characters.", nameof(thumbprint));
        }

        return normalized;
    }

    public static string ValidatePrincipal(string? principal)
    {
        if (string.IsNullOrWhiteSpace(principal) ||
            principal.Length > 256 ||
            !string.Equals(principal, principal.Trim(), StringComparison.Ordinal) ||
            principal.Any(character => char.IsControl(character)))
        {
            throw new ArgumentException("Principal IDs must be non-empty, trimmed, bounded, and contain no control characters.", nameof(principal));
        }

        return principal;
    }
}
