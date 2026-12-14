using System.Security.Cryptography;

namespace WindowsTunController.Audit.Evidence;

/// <summary>
/// Resolves a key identifier against verifier-controlled trust configuration.
/// Implementations return a new caller-owned ECDsa instance, or null for an unknown key.
/// </summary>
public interface ITrustedEvidenceKeyResolver
{
    ECDsa? ResolvePublicKey(string keyId);
}

/// <summary>
/// Optional verifier-controlled lifecycle metadata for trusted evidence keys.
/// Revocation is a hard deny: without an independently trusted timestamp and
/// historical policy, a pre-revocation signature is not grandfathered in.
/// </summary>
public interface ITrustedEvidenceKeyStatusResolver
{
    bool IsRevoked(string keyId);
}

/// <summary>
/// Immutable in-memory registry of pinned public keys. The registry configuration itself
/// must be provisioned and protected independently of the evidence producer and artifact.
/// </summary>
public sealed class TrustedEvidenceKeyRegistry : ITrustedEvidenceKeyResolver, ITrustedEvidenceKeyStatusResolver
{
    private readonly IReadOnlyDictionary<string, byte[]> _subjectPublicKeys;
    private readonly IReadOnlySet<string> _revokedKeyIds;

    public TrustedEvidenceKeyRegistry(IEnumerable<TrustedEvidencePublicKey> keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        var registry = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        var revokedKeyIds = new HashSet<string>(StringComparer.Ordinal);

        foreach (var entry in keys)
        {
            ArgumentNullException.ThrowIfNull(entry);
            ArgumentException.ThrowIfNullOrWhiteSpace(entry.KeyId);
            ArgumentException.ThrowIfNullOrWhiteSpace(entry.SubjectPublicKeyInfoBase64);
            ArgumentException.ThrowIfNullOrWhiteSpace(entry.Sha256Fingerprint);
            if (!string.Equals(entry.KeyId, entry.KeyId.Trim(), StringComparison.Ordinal))
            {
                throw new ArgumentException("Key identifiers must not contain leading or trailing whitespace.", nameof(keys));
            }

            if (entry.Sha256Fingerprint.Length != 64 ||
                !entry.Sha256Fingerprint.All(Uri.IsHexDigit))
            {
                throw new ArgumentException("Public key fingerprint must be a 64-character SHA-256 hexadecimal value.", nameof(keys));
            }

            byte[] encoded;
            try
            {
                encoded = Convert.FromBase64String(entry.SubjectPublicKeyInfoBase64);
            }
            catch (FormatException exception)
            {
                throw new ArgumentException("Public key must be valid base64 SubjectPublicKeyInfo.", nameof(keys), exception);
            }

            var fingerprint = Convert.ToHexString(SHA256.HashData(encoded));
            if (!string.Equals(fingerprint, entry.Sha256Fingerprint, StringComparison.OrdinalIgnoreCase))
            {
                throw new ArgumentException($"Public key fingerprint mismatch for key '{entry.KeyId}'.", nameof(keys));
            }

            using var key = ECDsa.Create();
            try
            {
                key.ImportSubjectPublicKeyInfo(encoded, out var bytesRead);
                var canonicalEncoding = key.ExportSubjectPublicKeyInfo();
                if (bytesRead != encoded.Length ||
                    !CryptographicOperations.FixedTimeEquals(canonicalEncoding, encoded) ||
                    !IsNistP256(key))
                {
                    throw new ArgumentException($"Key '{entry.KeyId}' is not a canonical NIST P-256 public key.", nameof(keys));
                }
            }
            catch (CryptographicException exception)
            {
                throw new ArgumentException($"Public key '{entry.KeyId}' is invalid.", nameof(keys), exception);
            }

            if (entry.Revoked && entry.RevokedAtUtc is null)
            {
                throw new ArgumentException($"Revoked key '{entry.KeyId}' must retain its revocation timestamp.", nameof(keys));
            }

            if (!entry.Revoked && entry.RevokedAtUtc is not null)
            {
                throw new ArgumentException($"Active key '{entry.KeyId}' must not have a revocation timestamp.", nameof(keys));
            }

            if (!registry.TryAdd(entry.KeyId, encoded))
            {
                throw new ArgumentException($"Duplicate trusted key identifier '{entry.KeyId}'.", nameof(keys));
            }

            if (entry.Revoked)
            {
                revokedKeyIds.Add(entry.KeyId);
            }
        }

        _subjectPublicKeys = registry;
        _revokedKeyIds = revokedKeyIds;
    }

    public bool IsRevoked(string keyId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        return _revokedKeyIds.Contains(keyId);
    }

    public ECDsa? ResolvePublicKey(string keyId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        if (IsRevoked(keyId) || !_subjectPublicKeys.TryGetValue(keyId, out var encoded))
        {
            return null;
        }

        var key = ECDsa.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(encoded, out var bytesRead);
            if (bytesRead != encoded.Length)
            {
                key.Dispose();
                return null;
            }

            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    private static bool IsNistP256(ECDsa key) =>
        key.KeySize == 256 && key.ExportParameters(false).Curve.Oid.Value == "1.2.840.10045.3.1.7";
}

/// <summary>
/// A public key pin. Fingerprint is uppercase or lowercase hexadecimal SHA-256
/// over the exact DER SubjectPublicKeyInfo bytes.
/// </summary>
public sealed record TrustedEvidencePublicKey(
    string KeyId,
    string SubjectPublicKeyInfoBase64,
    string Sha256Fingerprint,
    bool Revoked = false,
    DateTimeOffset? RevokedAtUtc = null);
