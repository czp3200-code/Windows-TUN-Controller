using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace WindowsTunController.Audit.Evidence;

/// <summary>
/// Canonical inputs for a provider-committed revocation event under protocol v1.
/// Provider-assigned fields must be populated from the authoritative transaction,
/// never copied from caller-controlled journal data.
/// </summary>
public sealed record EvidenceRevocationRequestV1(
    string ProviderId,
    string ScopeId,
    string OperationId,
    string KeyId,
    string ReasonCode,
    long ExpectedSequence,
    string ExpectedHistoryHash,
    string RequestNonce,
    IReadOnlyList<string> AuthorizationReferences)
{
    public int ProtocolVersion { get; init; } = 1;
}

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
public static partial class EvidenceRevocationProviderProtocolV1
{
    private static readonly byte[] RequestDomain = Encoding.ASCII.GetBytes("WTCR-REVOCATION-REQUEST-V1\0");
    private static readonly byte[] EventDomain = Encoding.ASCII.GetBytes("WTCR-REVOCATION-EVENT-V1\0");
    private static readonly byte[] GenesisDomain = Encoding.ASCII.GetBytes("WTCR-REVOCATION-GENESIS-V1\0");
    private static readonly byte[] ChainDomain = Encoding.ASCII.GetBytes("WTCR-REVOCATION-CHAIN-V1\0");
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>Computes the scope-specific sequence-zero history hash.</summary>
    public static byte[] ComputeGenesisHash(string providerId, string scopeId)
    {
        ValidateIdentifier(providerId, nameof(providerId));
        ValidateIdentifier(scopeId, nameof(scopeId));

        using var stream = new MemoryStream();
        stream.Write(GenesisDomain);
        WriteString(stream, providerId);
        WriteString(stream, scopeId);
        return SHA256.HashData(stream.ToArray());
    }

    /// <summary>Computes the next authoritative history hash from a verified event digest.</summary>
    public static byte[] ComputeHistoryHash(string previousHistoryHash, ReadOnlySpan<byte> eventDigest)
    {
        ValidateLowerHex(previousHistoryHash, 64, nameof(previousHistoryHash));
        if (eventDigest.Length != 32)
        {
            throw new ArgumentException("Event digest must contain exactly 32 bytes.", nameof(eventDigest));
        }

        using var stream = new MemoryStream();
        stream.Write(ChainDomain);
        stream.Write(Convert.FromHexString(previousHistoryHash));
        stream.Write(eventDigest);
        return SHA256.HashData(stream.ToArray());
    }

    /// <summary>
    /// Computes the idempotency digest for a submitted request. Authorization
    /// references are canonicalized in ordinal ASCII order and must be unique.
    /// </summary>
    public static byte[] ComputeRequestDigest(EvidenceRevocationRequestV1 value) =>
        SHA256.HashData(CreateRequestDigestPreimage(value));

    public static byte[] CreateRequestDigestPreimage(EvidenceRevocationRequestV1 value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.ProtocolVersion != 1)
        {
            throw new ArgumentException("Unsupported revocation request protocol version.", nameof(value));
        }

        ValidateIdentifier(value.ProviderId, nameof(value.ProviderId));
        ValidateIdentifier(value.ScopeId, nameof(value.ScopeId));
        ValidateIdentifier(value.OperationId, nameof(value.OperationId));
        ValidateIdentifier(value.KeyId, nameof(value.KeyId));
        ValidateIdentifier(value.ReasonCode, nameof(value.ReasonCode));
        ValidateLowerHex(value.OperationId, 32, nameof(value.OperationId));
        ValidateLowerHex(value.ExpectedHistoryHash, 64, nameof(value.ExpectedHistoryHash));
        ValidateLowerHex(value.RequestNonce, 32, nameof(value.RequestNonce));

        if (value.ExpectedSequence < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(value), "Expected sequence must be non-negative.");
        }

        ArgumentNullException.ThrowIfNull(value.AuthorizationReferences);
        if (value.AuthorizationReferences.Count > 64)
        {
            throw new ArgumentException("At most 64 authorization references are permitted.", nameof(value));
        }

        var references = value.AuthorizationReferences
            .Select(reference =>
            {
                ValidateIdentifier(reference, nameof(value.AuthorizationReferences));
                return reference;
            })
            .OrderBy(reference => reference, StringComparer.Ordinal)
            .ToArray();

        if (references.Distinct(StringComparer.Ordinal).Count() != references.Length)
        {
            throw new ArgumentException("Authorization references must be unique.", nameof(value));
        }

        using var stream = new MemoryStream();
        stream.Write(RequestDomain);
        WriteUInt16(stream, 1);
        WriteString(stream, value.ProviderId);
        WriteString(stream, value.ScopeId);
        WriteString(stream, value.OperationId);
        WriteString(stream, value.KeyId);
        WriteString(stream, value.ReasonCode);
        WriteInt64(stream, value.ExpectedSequence);
        stream.Write(Convert.FromHexString(value.ExpectedHistoryHash));
        WriteString(stream, value.RequestNonce);
        WriteUInt16(stream, checked((ushort)references.Length));
        foreach (var reference in references)
        {
            WriteString(stream, reference);
        }

        return stream.ToArray();
    }

    /// <summary>
    /// Computes the normative SHA-256 event digest defined by
    /// docs/external-revocation-provider-protocol-v1.md.
    /// </summary>
    public static byte[] ComputeEventDigest(EvidenceRevocationEventV1 value) =>
        SHA256.HashData(CreateEventDigestPreimage(value));

    public static byte[] CreateEventDigestPreimage(EvidenceRevocationEventV1 value)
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

        return stream.ToArray();
    }

    private static void Validate(EvidenceRevocationEventV1 value)
    {
        ValidateIdentifier(value.ProviderId, nameof(value.ProviderId));
        ValidateIdentifier(value.ScopeId, nameof(value.ScopeId));
        ValidateIdentifier(value.OperationId, nameof(value.OperationId));
        ValidateIdentifier(value.KeyId, nameof(value.KeyId));
        ValidateIdentifier(value.ReasonCode, nameof(value.ReasonCode));
        ValidateIdentifier(value.PrincipalId, nameof(value.PrincipalId));

        ValidateLowerHex(value.OperationId, 32, nameof(value));
        ValidateLowerHex(value.ExpectedHistoryHash, 64, nameof(value));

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

    private static void ValidateLowerHex(string value, int expectedLength, string parameterName)
    {
        if (value is null || value.Length != expectedLength || !IsLowerHex(value))
        {
            throw new ArgumentException($"Value must be {expectedLength} lowercase hexadecimal characters.", parameterName);
        }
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
