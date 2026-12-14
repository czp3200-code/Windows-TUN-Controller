using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace WindowsTunController.Audit.Evidence;

/// <summary>
/// Canonical inputs for a provider-committed revocation event under protocol v1.
/// Provider-assigned fields must be populated from the authoritative transaction,
/// never copied from caller-controlled journal data.
/// </summary>
public sealed record EvidenceRevocationEventV1(
    string ProviderId,
    string ScopeId,
    string OperationId,
    string KeyId,
    string ReasonCode,
    string PrincipalId,
    long ExpectedSequence,
    string ExpectedHistoryHash,
    long ProviderCommitTimeUnixMs,
    long EventSequence);

/// <summary>
/// Protocol-v1 canonical event encoding. This is a deterministic encoding primitive,
/// not a provider, authorization decision, receipt verifier, or trust anchor.
/// </summary>
public static class EvidenceRevocationProviderProtocolV1
{
    private static readonly byte[] EventDomain = Encoding.ASCII.GetBytes("WTCR-REVOCATION-EVENT-V1\0");
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>
    /// Computes the normative SHA-256 event digest defined by
    /// docs/external-revocation-provider-protocol-v1.md.
    /// </summary>
    public static byte[] ComputeEventDigest(EvidenceRevocationEventV1 value)
    {
        ArgumentNullException.ThrowIfNull(value);
        Validate(value);

        using var stream = new MemoryStream();
        stream.Write(EventDomain);
        WriteUInt16(stream, 1);
        WriteString(stream, value.ProviderId);
        WriteString(stream, value.ScopeId);
        WriteString(stream, value.OperationId);
        WriteString(stream, value.KeyId);
        WriteString(stream, value.ReasonCode);
        WriteString(stream, value.PrincipalId);
        WriteInt64(stream, value.ExpectedSequence);
        stream.Write(Convert.FromHexString(value.ExpectedHistoryHash));
        WriteInt64(stream, value.ProviderCommitTimeUnixMs);
        WriteInt64(stream, value.EventSequence);

        return SHA256.HashData(stream.ToArray());
    }

    private static void Validate(EvidenceRevocationEventV1 value)
    {
        ValidateIdentifier(value.ProviderId, nameof(value.ProviderId));
        ValidateIdentifier(value.ScopeId, nameof(value.ScopeId));
        ValidateIdentifier(value.OperationId, nameof(value.OperationId));
        ValidateIdentifier(value.KeyId, nameof(value.KeyId));
        ValidateIdentifier(value.ReasonCode, nameof(value.ReasonCode));
        ValidateIdentifier(value.PrincipalId, nameof(value.PrincipalId));

        if (value.OperationId.Length != 32 || !IsLowerHex(value.OperationId))
        {
            throw new ArgumentException("Operation ID must be 32 lowercase hexadecimal characters.", nameof(value));
        }

        if (value.ExpectedHistoryHash.Length != 64 || !IsLowerHex(value.ExpectedHistoryHash))
        {
            throw new ArgumentException("Expected history hash must be 64 lowercase hexadecimal characters.", nameof(value));
        }

        if (value.ExpectedSequence < 0 ||
            value.ProviderCommitTimeUnixMs < 0 ||
            value.EventSequence != checked(value.ExpectedSequence + 1))
        {
            throw new ArgumentOutOfRangeException(nameof(value), "Event sequence must be exactly the next non-negative sequence.");
        }
    }

    private static void ValidateIdentifier(string value, string parameterName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value, parameterName);
        if (!string.Equals(value, value.Trim(), StringComparison.Ordinal) ||
            value.Length > 1024 ||
            value.Any(character => character == '\0' || character > 0x7f))
        {
            throw new ArgumentException("Protocol v1 identifiers must be non-empty, trimmed ASCII without NUL and at most 1024 characters.", parameterName);
        }

        _ = StrictUtf8.GetByteCount(value.Normalize(NormalizationForm.FormC));
    }

    private static bool IsLowerHex(string value) =>
        value.All(character => character is >= '0' and <= '9' or >= 'a' and <= 'f');

    private static void WriteUInt16(Stream stream, ushort value)
    {
        Span<byte> bytes = stackalloc byte[sizeof(ushort)];
        BinaryPrimitives.WriteUInt16BigEndian(bytes, value);
        stream.Write(bytes);
    }

    private static void WriteInt64(Stream stream, long value)
    {
        Span<byte> bytes = stackalloc byte[sizeof(long)];
        BinaryPrimitives.WriteInt64BigEndian(bytes, value);
        stream.Write(bytes);
    }

    private static void WriteString(Stream stream, string value)
    {
        var bytes = StrictUtf8.GetBytes(value.Normalize(NormalizationForm.FormC));
        Span<byte> length = stackalloc byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32BigEndian(length, checked((uint)bytes.Length));
        stream.Write(length);
        stream.Write(bytes);
    }
}
