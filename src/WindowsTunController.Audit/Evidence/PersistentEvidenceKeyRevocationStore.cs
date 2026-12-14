using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace WindowsTunController.Audit.Evidence;

/// <summary>
/// Read-only view of an independently protected monotonic checkpoint for the
/// revocation journal. Advancing the checkpoint requires the future authorized-event
/// provider protocol; a sequence/hash-only CAS is deliberately not exposed here.
/// </summary>
public sealed record EvidenceRevocationAnchorState(long Sequence, string JournalHash);

/// <summary>
/// Test seam for a bounded, local/in-process checkpoint source only.
/// Do not implement this interface with a remote network provider: the current
/// synchronous read is performed while the cooperative journal lock is held and
/// has no cancellation or deadline contract. Production providers require a
/// separate asynchronous protocol and must not perform network I/O under this lock.
/// </summary>
public interface IEvidenceRevocationHighWaterAnchor
{
    EvidenceRevocationAnchorState ReadState();
}

/// <summary>
/// Validates that the local journal exactly matches the independently protected
/// checkpoint. A local journal ahead of or behind the checkpoint is rejected.
/// This recovery/validation method never advances the external anchor from local data.
/// </summary>
internal static class EvidenceRevocationAnchorValidation
{
    public static bool ValidateSynchronizedState(
        PersistentEvidenceKeyRevocationStore store,
        IEvidenceRevocationHighWaterAnchor anchor)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(anchor);

        var local = store.GetAnchorState();
        var anchored = anchor.ReadState();
        if (local.Sequence < 0 ||
            anchored.Sequence < 0 ||
            !IsValidHash(local.JournalHash) ||
            !IsValidHash(anchored.JournalHash) ||
            local.Sequence != anchored.Sequence)
        {
            return false;
        }

        return string.Equals(local.JournalHash, anchored.JournalHash, StringComparison.Ordinal);

        static bool IsValidHash(string value) =>
            value is { Length: 64 } && value.All(Uri.IsHexDigit);
    }
}

/// <summary>
/// Durable local revocation journal. Each append is serialized across processes by an
/// exclusive lock file, flushed to disk, and linked to the preceding record by SHA-256.
/// This detects accidental corruption and ordinary partial writes, but does NOT prevent
/// a privileged attacker from replacing the journal with an older valid copy. Production
/// anti-rollback requires an independently protected monotonic anchor.
/// </summary>
public sealed class PersistentEvidenceKeyRevocationStore
{
    private const int SchemaVersion = 1;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly string _journalPath;
    private readonly string _lockPath;

    public PersistentEvidenceKeyRevocationStore(string journalPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(journalPath);
        _journalPath = Path.GetFullPath(journalPath);
        _lockPath = _journalPath + ".lock";
        Directory.CreateDirectory(Path.GetDirectoryName(_journalPath)!);
    }

    internal long GetHighWaterSequence() => GetAnchorState().Sequence;

    internal EvidenceRevocationAnchorState GetAnchorState()
    {
        using var heldLock = AcquireLock();
        var state = ReadState();
        return new EvidenceRevocationAnchorState(state.Sequence, state.LastHash);
    }

    internal bool IsRevoked(string keyId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        using var heldLock = AcquireLock();
        return ReadState().RevokedKeyIds.Contains(keyId);
    }

    /// <summary>
    /// Reads the journal once and compares that exact in-memory state with the
    /// independent checkpoint while holding the journal's process lock. The returned
    /// revocation decision is derived from that same state; callers must not perform
    /// a separate synchronization check followed by another journal read.
    /// </summary>
    internal bool IsRevokedAtSynchronizedCheckpoint(
        string keyId,
        IEvidenceRevocationHighWaterAnchor anchor)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        ArgumentNullException.ThrowIfNull(anchor);

        using var heldLock = AcquireLock();
        var state = ReadState();
        var anchored = anchor.ReadState();

        if (state.Sequence < 0 ||
            anchored.Sequence < 0 ||
            !IsSha256Hex(state.LastHash) ||
            !IsSha256Hex(anchored.JournalHash) ||
            state.Sequence != anchored.Sequence ||
            !string.Equals(state.LastHash, anchored.JournalHash, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                "Evidence key resolution is blocked because the local revocation journal does not match the independent checkpoint.");
        }

        // The decision is linearized at the provider checkpoint read above. A
        // production provider must additionally define freshness/lease semantics for
        // revocations committed concurrently after this read.
        return state.RevokedKeyIds.Contains(keyId);
    }

    /// <summary>
    /// Appends a local journal record for isolated tests and controlled in-assembly
    /// recovery tooling. This method does not authorize a revocation with an external
    /// provider and must never be exposed as a production revocation API.
    /// </summary>
    internal long Revoke(string keyId, DateTimeOffset revokedAtUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        if (!string.Equals(keyId, keyId.Trim(), StringComparison.Ordinal))
        {
            throw new ArgumentException("Key identifiers must not contain surrounding whitespace.", nameof(keyId));
        }

        if (revokedAtUtc == default)
        {
            throw new ArgumentOutOfRangeException(nameof(revokedAtUtc), "Revocation timestamp must be explicitly supplied.");
        }

        using var heldLock = AcquireLock();
        var state = ReadState();
        if (state.RevokedKeyIds.Contains(keyId))
        {
            return state.Sequence;
        }

        var record = new JournalRecord(
            SchemaVersion,
            checked(state.Sequence + 1),
            keyId,
            revokedAtUtc.ToUniversalTime(),
            state.LastHash,
            string.Empty);
        record = record with { RecordHash = ComputeRecordHash(record) };
        var line = JsonSerializer.Serialize(record, JsonOptions) + "\n";
        var bytes = new UTF8Encoding(false, true).GetBytes(line);

        using var stream = new FileStream(
            _journalPath,
            FileMode.Append,
            FileAccess.Write,
            FileShare.Read,
            bufferSize: 4096,
            options: FileOptions.WriteThrough);
        stream.Write(bytes);
        stream.Flush(flushToDisk: true);
        return record.Sequence;
    }

    private JournalState ReadState()
    {
        if (!File.Exists(_journalPath))
        {
            return new JournalState(0, new HashSet<string>(StringComparer.Ordinal), new string('0', 64));
        }

        var revoked = new HashSet<string>(StringComparer.Ordinal);
        var sequence = 0L;
        var previousHash = new string('0', 64);
        var bytes = File.ReadAllBytes(_journalPath);
        if (bytes.Length == 0 || bytes[^1] != (byte)'\n')
        {
            throw new InvalidDataException("Revocation journal has an incomplete trailing record.");
        }

        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(bytes);
        }
        catch (DecoderFallbackException exception)
        {
            throw new InvalidDataException("Revocation journal is not valid UTF-8.", exception);
        }

        var lines = text.Split('\n');
        for (var index = 0; index < lines.Length - 1; index++)
        {
            if (string.IsNullOrWhiteSpace(lines[index]))
            {
                throw new InvalidDataException("Revocation journal contains an empty record.");
            }

            JournalRecord record;
            try
            {
                record = JsonSerializer.Deserialize<JournalRecord>(lines[index], JsonOptions)
                    ?? throw new InvalidDataException("Revocation journal record is null.");
            }
            catch (JsonException exception)
            {
                throw new InvalidDataException("Revocation journal contains malformed JSON.", exception);
            }

            if (record.SchemaVersion != SchemaVersion ||
                record.Sequence != checked(sequence + 1) ||
                string.IsNullOrWhiteSpace(record.KeyId) ||
                !string.Equals(record.KeyId, record.KeyId.Trim(), StringComparison.Ordinal) ||
                record.RevokedAtUtc == default ||
                !string.Equals(record.PreviousHash, previousHash, StringComparison.Ordinal) ||
                !IsSha256Hex(record.RecordHash) ||
                !string.Equals(record.RecordHash, ComputeRecordHash(record with { RecordHash = string.Empty }), StringComparison.Ordinal))
            {
                throw new InvalidDataException($"Revocation journal integrity failure at sequence {record.Sequence}.");
            }

            if (!revoked.Add(record.KeyId))
            {
                throw new InvalidDataException($"Duplicate revocation event for key '{record.KeyId}'.");
            }

            sequence = record.Sequence;
            previousHash = record.RecordHash;
        }

        return new JournalState(sequence, revoked, previousHash);
    }

    private FileStream AcquireLock()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_lockPath)!);
        for (var attempt = 0; attempt < 500; attempt++)
        {
            try
            {
                return new FileStream(_lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException) when (attempt < 499)
            {
                Thread.Sleep(10);
            }
        }

        throw new IOException("Could not acquire the revocation journal process lock.");
    }

    private static string ComputeRecordHash(JournalRecord record)
    {
        var canonical = string.Join("\n",
            record.SchemaVersion.ToString(System.Globalization.CultureInfo.InvariantCulture),
            record.Sequence.ToString(System.Globalization.CultureInfo.InvariantCulture),
            Convert.ToBase64String(Encoding.UTF8.GetBytes(record.KeyId)),
            record.RevokedAtUtc.ToUniversalTime().Ticks.ToString(System.Globalization.CultureInfo.InvariantCulture),
            record.PreviousHash);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    private static bool IsSha256Hex(string? value) =>
        value is { Length: 64 } && value.All(Uri.IsHexDigit);

    private sealed record JournalRecord(
        int SchemaVersion,
        long Sequence,
        string KeyId,
        DateTimeOffset RevokedAtUtc,
        string PreviousHash,
        string RecordHash);

    private sealed record JournalState(long Sequence, HashSet<string> RevokedKeyIds, string LastHash);
}

/// <summary>
/// Adds durable revocation checks to a separately provisioned public-key resolver.
/// The underlying public-key trust configuration remains independently managed.
/// </summary>
public sealed class PersistentRevocationAwareEvidenceKeyResolver :
    ITrustedEvidenceKeyResolver,
    ITrustedEvidenceKeyStatusResolver
{
    private readonly ITrustedEvidenceKeyResolver _inner;
    private readonly PersistentEvidenceKeyRevocationStore _revocations;
    private readonly IEvidenceRevocationHighWaterAnchor _anchor;

    public PersistentRevocationAwareEvidenceKeyResolver(
        ITrustedEvidenceKeyResolver inner,
        PersistentEvidenceKeyRevocationStore revocations,
        IEvidenceRevocationHighWaterAnchor anchor)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _revocations = revocations ?? throw new ArgumentNullException(nameof(revocations));
        _anchor = anchor ?? throw new ArgumentNullException(nameof(anchor));
    }

    public bool IsRevoked(string keyId) =>
        _revocations.IsRevokedAtSynchronizedCheckpoint(keyId, _anchor);

    public ECDsa? ResolvePublicKey(string keyId) =>
        _revocations.IsRevokedAtSynchronizedCheckpoint(keyId, _anchor)
            ? null
            : _inner.ResolvePublicKey(keyId);
}
