using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Numerics;
using System.Text;

namespace WindowsTunController.Audit.Evidence;

public sealed record EvidenceRevocationCheckpointV1(
    int ProtocolVersion,
    string ProviderId,
    string ScopeId,
    long Sequence,
    string HistoryHash,
    string CheckpointId,
    long IssuedAtUnixMs,
    long ExpiresAtUnixMs,
    string SigningKeyId,
    string Signature);

public sealed record EvidenceRevocationReceiptV1(
    int ProtocolVersion,
    string ProviderId,
    string ScopeId,
    string OperationId,
    string EventDigest,
    long PriorSequence,
    string PriorHistoryHash,
    long ResultSequence,
    string ResultHistoryHash,
    string EventId,
    long CommitTimeUnixMs,
    string PolicyVersion,
    string DecisionId,
    string SigningKeyId,
    string Signature);

/// <summary>
/// Verifier-controlled provider identity and signing-key pins. Public keys are
/// imported from SubjectPublicKeyInfo; private key material is never accepted.
/// Key revocation is an explicit trust-store update, not a provider self-assertion.
/// </summary>
public sealed class EvidenceRevocationProviderTrustV1
{
    private static readonly BigInteger P256Order = BigInteger.Parse(
        "0FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
        System.Globalization.NumberStyles.HexNumber);
    private readonly string _providerId;

    public string ProviderId => _providerId;
    private readonly Dictionary<string, byte[]> _publicKeys;
    private readonly HashSet<string> _revokedKeyIds;

    public EvidenceRevocationProviderTrustV1(
        string providerId,
        IReadOnlyDictionary<string, byte[]> publicKeys,
        IEnumerable<string>? revokedKeyIds = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(providerId);
        ArgumentNullException.ThrowIfNull(publicKeys);
        _providerId = providerId;
        _publicKeys = new Dictionary<string, byte[]>(StringComparer.Ordinal);

        foreach (var pair in publicKeys)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(pair.Key);
            ArgumentNullException.ThrowIfNull(pair.Value);
            if (!_publicKeys.TryAdd(pair.Key, pair.Value.ToArray()))
            {
                throw new ArgumentException("Duplicate provider signing key ID.", nameof(publicKeys));
            }

            using var key = ImportPublicKey(pair.Value);
            if (key.KeySize != 256)
            {
                throw new ArgumentException("Protocol v1 provider keys must use ECDSA P-256.", nameof(publicKeys));
            }
        }

        _revokedKeyIds = new HashSet<string>(revokedKeyIds ?? Array.Empty<string>(), StringComparer.Ordinal);
        if (_revokedKeyIds.Any(string.IsNullOrWhiteSpace))
        {
            throw new ArgumentException("Revoked key IDs must be non-empty.", nameof(revokedKeyIds));
        }
    }

    public bool VerifyCheckpoint(
        EvidenceRevocationCheckpointV1 checkpoint,
        string expectedScopeId,
        DateTimeOffset trustedNow,
        TimeSpan allowedClockSkew,
        TimeSpan maximumLifetime)
    {
        if (checkpoint is null ||
            string.IsNullOrWhiteSpace(expectedScopeId) ||
            allowedClockSkew < TimeSpan.Zero ||
            maximumLifetime <= TimeSpan.Zero ||
            checkpoint.ProtocolVersion != 1 ||
            !string.Equals(checkpoint.ProviderId, _providerId, StringComparison.Ordinal) ||
            !string.Equals(checkpoint.ScopeId, expectedScopeId, StringComparison.Ordinal) ||
            checkpoint.Sequence < 0 ||
            !IsLowerHex(checkpoint.HistoryHash, 64) ||
            string.IsNullOrWhiteSpace(checkpoint.CheckpointId) ||
            checkpoint.CheckpointId.Length > 128 ||
            checkpoint.IssuedAtUnixMs < 0 ||
            checkpoint.ExpiresAtUnixMs <= checkpoint.IssuedAtUnixMs ||
            string.IsNullOrWhiteSpace(checkpoint.SigningKeyId) ||
            string.IsNullOrWhiteSpace(checkpoint.Signature) ||
            !TryGetTrustedKey(checkpoint.SigningKeyId, out var publicKey))
        {
            return false;
        }

        DateTimeOffset issuedAt;
        DateTimeOffset expiresAt;
        try
        {
            issuedAt = DateTimeOffset.FromUnixTimeMilliseconds(checkpoint.IssuedAtUnixMs);
            expiresAt = DateTimeOffset.FromUnixTimeMilliseconds(checkpoint.ExpiresAtUnixMs);
        }
        catch (ArgumentOutOfRangeException)
        {
            return false;
        }

        if (expiresAt - issuedAt > maximumLifetime ||
            issuedAt > trustedNow + allowedClockSkew ||
            expiresAt < trustedNow - allowedClockSkew)
        {
            return false;
        }

        try
        {
            return VerifySignature(
                publicKey,
                EvidenceRevocationProviderProtocolV1.CreateCheckpointSignaturePayload(checkpoint),
                checkpoint.Signature);
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (OverflowException)
        {
            return false;
        }
    }

    public bool VerifyReceipt(
        EvidenceRevocationReceiptV1 receipt,
        string expectedScopeId,
        string expectedOperationId,
        long expectedPriorSequence,
        string expectedPriorHistoryHash)
    {
        if (receipt is null ||
            receipt.ProtocolVersion != 1 ||
            !string.Equals(receipt.ProviderId, _providerId, StringComparison.Ordinal) ||
            !string.Equals(receipt.ScopeId, expectedScopeId, StringComparison.Ordinal) ||
            !string.Equals(receipt.OperationId, expectedOperationId, StringComparison.Ordinal) ||
            !IsLowerHex(receipt.OperationId, 32) ||
            !IsLowerHex(receipt.EventDigest, 64) ||
            receipt.PriorSequence != expectedPriorSequence ||
            !string.Equals(receipt.PriorHistoryHash, expectedPriorHistoryHash, StringComparison.Ordinal) ||
            !IsLowerHex(receipt.PriorHistoryHash, 64) ||
            receipt.PriorSequence == long.MaxValue ||
            receipt.ResultSequence != receipt.PriorSequence + 1 ||
            !IsLowerHex(receipt.ResultHistoryHash, 64) ||
            receipt.CommitTimeUnixMs < 0 ||
            string.IsNullOrWhiteSpace(receipt.EventId) ||
            string.IsNullOrWhiteSpace(receipt.PolicyVersion) ||
            string.IsNullOrWhiteSpace(receipt.DecisionId) ||
            string.IsNullOrWhiteSpace(receipt.SigningKeyId) ||
            string.IsNullOrWhiteSpace(receipt.Signature) ||
            !TryGetTrustedKey(receipt.SigningKeyId, out var publicKey))
        {
            return false;
        }

        var expectedResultHash = EvidenceRevocationProviderProtocolV1.ComputeHistoryHash(
            receipt.PriorHistoryHash,
            Convert.FromHexString(receipt.EventDigest));
        if (!CryptographicOperations.FixedTimeEquals(
                expectedResultHash,
                Convert.FromHexString(receipt.ResultHistoryHash)))
        {
            return false;
        }

        try
        {
            return VerifySignature(
                publicKey,
                EvidenceRevocationProviderProtocolV1.CreateReceiptSignaturePayload(receipt),
                receipt.Signature);
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (OverflowException)
        {
            return false;
        }
    }

    private bool TryGetTrustedKey(string keyId, out byte[] publicKey)
    {
        if (_revokedKeyIds.Contains(keyId))
        {
            publicKey = Array.Empty<byte>();
            return false;
        }

        return _publicKeys.TryGetValue(keyId, out publicKey!);
    }

    private static ECDsa ImportPublicKey(byte[] subjectPublicKeyInfo)
    {
        var key = ECDsa.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(subjectPublicKeyInfo, out var bytesRead);
            if (bytesRead != subjectPublicKeyInfo.Length)
            {
                throw new CryptographicException("Trailing bytes in provider public key.");
            }

            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    private static bool VerifySignature(byte[] subjectPublicKeyInfo, byte[] payload, string signatureBase64)
    {
        try
        {
            var signature = Convert.FromBase64String(signatureBase64);
            if (signature.Length != 64)
            {
                return false;
            }

            var r = new BigInteger(signature.AsSpan(0, 32), isUnsigned: true, isBigEndian: true);
            var s = new BigInteger(signature.AsSpan(32, 32), isUnsigned: true, isBigEndian: true);
            if (r <= BigInteger.Zero || r >= P256Order ||
                s <= BigInteger.Zero || s > P256Order / 2)
            {
                return false;
            }

            using var key = ImportPublicKey(subjectPublicKeyInfo);
            return key.VerifyData(
                payload,
                signature,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (FormatException)
        {
            return false;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static bool IsLowerHex(string? value, int length) =>
        value is { Length: var actualLength } &&
        actualLength == length &&
        value.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f');
}

public static partial class EvidenceRevocationProviderProtocolV1
{
    private static readonly byte[] CheckpointDomain =
        Encoding.ASCII.GetBytes("WTCR-REVOCATION-CHECKPOINT-V1\0");
    private static readonly byte[] ReceiptDomain =
        Encoding.ASCII.GetBytes("WTCR-REVOCATION-RECEIPT-V1\0");

    public static byte[] CreateCheckpointSignaturePayload(EvidenceRevocationCheckpointV1 value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.ProtocolVersion != 1 ||
            value.Sequence < 0 ||
            value.IssuedAtUnixMs < 0 ||
            value.ExpiresAtUnixMs < 0 ||
            value.ExpiresAtUnixMs <= value.IssuedAtUnixMs ||
            !IsProtocolHash(value.HistoryHash) ||
            string.IsNullOrWhiteSpace(value.SigningKeyId))
        {
            throw new ArgumentException("Invalid protocol-v1 checkpoint fields.", nameof(value));
        }

        using var stream = new MemoryStream();
        stream.Write(CheckpointDomain);
        WriteProtocolUInt16(stream, 1);
        WriteProtocolString(stream, value.ProviderId);
        WriteProtocolString(stream, value.ScopeId);
        WriteProtocolInt64(stream, value.Sequence);
        stream.Write(Convert.FromHexString(value.HistoryHash));
        WriteProtocolString(stream, value.CheckpointId);
        WriteProtocolInt64(stream, value.IssuedAtUnixMs);
        WriteProtocolInt64(stream, value.ExpiresAtUnixMs);
        WriteProtocolString(stream, value.SigningKeyId);
        return stream.ToArray();
    }

    public static byte[] CreateReceiptSignaturePayload(EvidenceRevocationReceiptV1 value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.ProtocolVersion != 1 ||
            value.PriorSequence < 0 ||
            value.ResultSequence != checked(value.PriorSequence + 1) ||
            value.CommitTimeUnixMs < 0 ||
            !IsProtocolHash(value.EventDigest) ||
            !IsProtocolHash(value.PriorHistoryHash) ||
            !IsProtocolHash(value.ResultHistoryHash) ||
            !IsProtocolIdentifier(value.OperationId) ||
            !IsProtocolIdentifier(value.EventId) ||
            !IsProtocolIdentifier(value.PolicyVersion) ||
            !IsProtocolIdentifier(value.DecisionId) ||
            !IsProtocolIdentifier(value.SigningKeyId))
        {
            throw new ArgumentException("Invalid protocol-v1 receipt fields.", nameof(value));
        }

        using var stream = new MemoryStream();
        stream.Write(ReceiptDomain);
        WriteProtocolUInt16(stream, 1);
        WriteProtocolString(stream, value.ProviderId);
        WriteProtocolString(stream, value.ScopeId);
        WriteProtocolString(stream, value.OperationId);
        stream.Write(Convert.FromHexString(value.EventDigest));
        WriteProtocolInt64(stream, value.PriorSequence);
        stream.Write(Convert.FromHexString(value.PriorHistoryHash));
        WriteProtocolInt64(stream, value.ResultSequence);
        stream.Write(Convert.FromHexString(value.ResultHistoryHash));
        WriteProtocolString(stream, value.EventId);
        WriteProtocolInt64(stream, value.CommitTimeUnixMs);
        WriteProtocolString(stream, value.PolicyVersion);
        WriteProtocolString(stream, value.DecisionId);
        WriteProtocolString(stream, value.SigningKeyId);
        return stream.ToArray();
    }

    private static bool IsProtocolIdentifier(string? value) =>
        value is { Length: > 0 and <= 1024 } &&
        value.All(character => character != '\0' && character <= 0x7f);

    private static bool IsProtocolHash(string? value) =>
        value is { Length: 64 } &&
        value.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f');

    private static void WriteProtocolUInt16(Stream stream, ushort value)
    {
        Span<byte> bytes = stackalloc byte[sizeof(ushort)];
        BinaryPrimitives.WriteUInt16BigEndian(bytes, value);
        stream.Write(bytes);
    }

    private static void WriteProtocolInt64(Stream stream, long value)
    {
        Span<byte> bytes = stackalloc byte[sizeof(long)];
        BinaryPrimitives.WriteInt64BigEndian(bytes, value);
        stream.Write(bytes);
    }

    private static void WriteProtocolString(Stream stream, string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        if (value.Length > 1024 || value.Any(character => character == '\0' || character > 0x7f))
        {
            throw new ArgumentException("Protocol v1 signed strings must be bounded ASCII.");
        }

        var bytes = Encoding.UTF8.GetBytes(value);
        Span<byte> length = stackalloc byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32BigEndian(length, checked((uint)bytes.Length));
        stream.Write(length);
        stream.Write(bytes);
    }
}
