using System.Security.Cryptography;
using System.Text;

namespace WindowsTunController.Audit.Evidence;

/// <summary>
/// A root-signed registry snapshot. The root public key must be provisioned independently
/// by the verifier; minimumAcceptedVersion must come from durable verifier-controlled state.
/// </summary>
public sealed record SignedTrustedEvidenceKeyRegistry(
    long Version,
    IReadOnlyList<TrustedEvidencePublicKey> Keys,
    IReadOnlyList<string> RevokedKeyIds,
    string SignatureBase64)
{
    public static SignedTrustedEvidenceKeyRegistry Create(
        long version,
        IReadOnlyList<TrustedEvidencePublicKey> keys,
        IReadOnlyList<string> revokedKeyIds,
        ECDsa rootSigningKey)
    {
        ArgumentNullException.ThrowIfNull(rootSigningKey);
        ValidateRootKey(rootSigningKey);
        ValidateContents(version, keys, revokedKeyIds);

        var unsigned = new SignedTrustedEvidenceKeyRegistry(
            version, keys.ToArray(), revokedKeyIds.ToArray(), string.Empty);
        var signature = rootSigningKey.SignData(
            unsigned.GetCanonicalPayload(),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return unsigned with { SignatureBase64 = Convert.ToBase64String(signature) };
    }

    /// <summary>
    /// Validates the registry signature against an out-of-band root key and rejects
    /// snapshots at or below the verifier's durable version floor. The caller must
    /// persist the accepted Version atomically; this method alone cannot prevent rollback.
    /// </summary>
    public TrustedEvidenceKeyRegistry VerifyAndLoad(
        ECDsa independentlyTrustedRootPublicKey,
        long minimumAcceptedVersion)
    {
        ArgumentNullException.ThrowIfNull(independentlyTrustedRootPublicKey);
        ValidateRootKey(independentlyTrustedRootPublicKey);
        if (minimumAcceptedVersion < 0 || Version <= minimumAcceptedVersion ||
            string.IsNullOrWhiteSpace(SignatureBase64))
        {
            throw new CryptographicException("Registry version is stale or signature is missing.");
        }

        ValidateContents(Version, Keys, RevokedKeyIds);

        byte[] signature;
        try
        {
            signature = Convert.FromBase64String(SignatureBase64);
        }
        catch (FormatException exception)
        {
            throw new CryptographicException("Registry signature encoding is invalid.", exception);
        }

        if (!independentlyTrustedRootPublicKey.VerifyData(
                GetCanonicalPayload(),
                signature,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
        {
            throw new CryptographicException("Registry signature is not trusted.");
        }

        var revoked = new HashSet<string>(RevokedKeyIds, StringComparer.Ordinal);
        if (Keys.Any(key => revoked.Contains(key.KeyId)))
        {
            throw new CryptographicException("A revoked key is still present in the active key set.");
        }

        return new TrustedEvidenceKeyRegistry(Keys);
    }

    /// <summary>
    /// Verifies and loads a registry while atomically advancing verifier-controlled
    /// anti-rollback state. The store must be durable and independent of evidence input.
    /// </summary>
    public TrustedEvidenceKeyRegistry VerifyAndLoad(
        ECDsa independentlyTrustedRootPublicKey,
        ITrustedEvidenceRegistryVersionStore versionStore)
    {
        ArgumentNullException.ThrowIfNull(versionStore);

        // Read failures propagate: without the verifier's trusted floor, verification
        // cannot safely decide whether this registry is a replay.
        var currentVersion = versionStore.ReadCurrentVersion();
        if (currentVersion < 0)
        {
            throw new CryptographicException("Persisted registry version floor is invalid.");
        }

        var registry = VerifyAndLoad(independentlyTrustedRootPublicKey, currentVersion);
        if (!versionStore.TryAdvance(currentVersion, Version))
        {
            throw new CryptographicException(
                "Registry version floor changed concurrently; reload trusted state and retry.");
        }

        return registry;
    }

    private byte[] GetCanonicalPayload()
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true);
        writer.Write(Version);

        var orderedKeys = Keys.OrderBy(key => key.KeyId, StringComparer.Ordinal).ToArray();
        writer.Write(orderedKeys.Length);
        foreach (var key in orderedKeys)
        {
            WriteString(writer, key.KeyId);
            WriteString(writer, key.SubjectPublicKeyInfoBase64);
            WriteString(writer, key.Sha256Fingerprint.ToUpperInvariant());
        }

        var orderedRevocations = RevokedKeyIds.OrderBy(id => id, StringComparer.Ordinal).ToArray();
        writer.Write(orderedRevocations.Length);
        foreach (var keyId in orderedRevocations)
        {
            WriteString(writer, keyId);
        }

        writer.Flush();
        return stream.ToArray();
    }

    private static void ValidateContents(
        long version,
        IReadOnlyList<TrustedEvidencePublicKey> keys,
        IReadOnlyList<string> revokedKeyIds)
    {
        if (version <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(version));
        }

        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(revokedKeyIds);
        if (keys.Any(key => key is null) || revokedKeyIds.Any(string.IsNullOrWhiteSpace))
        {
            throw new ArgumentException("Registry contains null or blank entries.");
        }

        if (revokedKeyIds.Distinct(StringComparer.Ordinal).Count() != revokedKeyIds.Count)
        {
            throw new ArgumentException("Registry contains duplicate revoked key identifiers.");
        }

        if (keys.Select(key => key.KeyId).Distinct(StringComparer.Ordinal).Count() != keys.Count)
        {
            throw new ArgumentException("Registry contains duplicate active key identifiers.");
        }
    }

    private static void ValidateRootKey(ECDsa key)
    {
        var curve = key.ExportParameters(false).Curve.Oid.Value;
        if (key.KeySize != 256 || curve != "1.2.840.10045.3.1.7")
        {
            throw new ArgumentException("Registry root must be a NIST P-256 ECDSA key.", nameof(key));
        }
    }

    private static void WriteString(BinaryWriter writer, string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        writer.Write(bytes.Length);
        writer.Write(bytes);
    }
}
