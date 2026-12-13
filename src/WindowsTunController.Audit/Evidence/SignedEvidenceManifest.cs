using System.Security.Cryptography;
using System.Text;

namespace WindowsTunController.Audit.Evidence;

/// <summary>
/// A signed statement binding exact artifact bytes to caller-supplied workflow provenance.
/// The signer and its private key must be outside the supervised process trust boundary.
/// </summary>
public sealed record SignedEvidenceManifest(
    int SchemaVersion,
    string Repository,
    string CommitSha,
    string WorkflowPath,
    string WorkflowRevision,
    long RunId,
    int RunAttempt,
    string JobIdentity,
    string RunnerIdentity,
    string ArtifactName,
    long ArtifactLength,
    string ArtifactSha256,
    DateTimeOffset CollectionStartedAtUtc,
    DateTimeOffset CollectionEndedAtUtc,
    string KeyId,
    string SignatureBase64)
{
    public static SignedEvidenceManifest Create(
        ReadOnlySpan<byte> artifact,
        string repository,
        string commitSha,
        string workflowPath,
        string workflowRevision,
        long runId,
        int runAttempt,
        string jobIdentity,
        string runnerIdentity,
        string artifactName,
        DateTimeOffset collectionStartedAtUtc,
        DateTimeOffset collectionEndedAtUtc,
        string keyId,
        ECDsa signingKey)
    {
        ArgumentNullException.ThrowIfNull(signingKey);
        if (!IsNistP256(signingKey))
        {
            throw new ArgumentException("Evidence signing requires a 256-bit ECDSA key.", nameof(signingKey));
        }

        ValidateMetadata(
            repository, commitSha, workflowPath, workflowRevision, runId, runAttempt,
            jobIdentity, runnerIdentity, artifactName, collectionStartedAtUtc,
            collectionEndedAtUtc, keyId);

        var unsigned = new SignedEvidenceManifest(
            1,
            repository,
            commitSha,
            workflowPath,
            workflowRevision,
            runId,
            runAttempt,
            jobIdentity,
            runnerIdentity,
            artifactName,
            artifact.Length,
            Convert.ToHexString(SHA256.HashData(artifact)),
            collectionStartedAtUtc.ToUniversalTime(),
            collectionEndedAtUtc.ToUniversalTime(),
            keyId,
            string.Empty);

        var signature = signingKey.SignData(
            unsigned.GetCanonicalPayload(),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        return unsigned with { SignatureBase64 = Convert.ToBase64String(signature) };
    }

    /// <summary>
    /// Verifies the exact artifact bytes and the signed metadata using a separately
    /// trusted public key. A valid signature authenticates the signer, not the truth
    /// or completeness of observations made by the artifact producer.
    /// </summary>
    public bool Verify(ReadOnlySpan<byte> artifact, ECDsa trustedPublicKey)
    {
        ArgumentNullException.ThrowIfNull(trustedPublicKey);
        if (!IsNistP256(trustedPublicKey))
        {
            return false;
        }

        if (SchemaVersion != 1 ||
            ArtifactLength < 0 ||
            ArtifactLength != artifact.Length ||
            !IsSha256Hex(ArtifactSha256) ||
            !CryptographicOperations.FixedTimeEquals(
                Convert.FromHexString(ArtifactSha256),
                SHA256.HashData(artifact)) ||
            string.IsNullOrWhiteSpace(KeyId) ||
            string.IsNullOrWhiteSpace(SignatureBase64))
        {
            return false;
        }

        try
        {
            ValidateMetadata(
                Repository, CommitSha, WorkflowPath, WorkflowRevision, RunId, RunAttempt,
                JobIdentity, RunnerIdentity, ArtifactName, CollectionStartedAtUtc,
                CollectionEndedAtUtc, KeyId);

            var signature = Convert.FromBase64String(SignatureBase64);
            return trustedPublicKey.VerifyData(
                GetCanonicalPayload(),
                signature,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (ArgumentException)
        {
            return false;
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

    /// <summary>
    /// Verifies the signature and requires the signed provenance to match the caller's
    /// independently selected repository, commit, workflow path, and workflow revision.
    /// Cryptographic verification alone does not establish that a validly signed manifest
    /// belongs to the specific build or repository a caller intended to inspect.
    /// </summary>
    public bool VerifyForExpectedProvenance(
        ReadOnlySpan<byte> artifact,
        ECDsa trustedPublicKey,
        string expectedRepository,
        string expectedCommitSha,
        string expectedWorkflowPath,
        string expectedWorkflowRevision)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedRepository);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedCommitSha);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedWorkflowPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedWorkflowRevision);

        return string.Equals(Repository, expectedRepository, StringComparison.Ordinal) &&
            string.Equals(CommitSha, expectedCommitSha, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(WorkflowPath, expectedWorkflowPath, StringComparison.Ordinal) &&
            string.Equals(WorkflowRevision, expectedWorkflowRevision, StringComparison.OrdinalIgnoreCase) &&
            Verify(artifact, trustedPublicKey);
    }

    /// <summary>
    /// Verifies expected provenance using a verifier-controlled key resolver. This keeps
    /// provenance matching and trusted-key selection in one operation for normal callers.
    /// </summary>
    public bool VerifyForExpectedProvenance(
        ReadOnlySpan<byte> artifact,
        ITrustedEvidenceKeyResolver trustedKeys,
        string expectedRepository,
        string expectedCommitSha,
        string expectedWorkflowPath,
        string expectedWorkflowRevision)
    {
        ArgumentNullException.ThrowIfNull(trustedKeys);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedRepository);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedCommitSha);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedWorkflowPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedWorkflowRevision);

        return string.Equals(Repository, expectedRepository, StringComparison.Ordinal) &&
            string.Equals(CommitSha, expectedCommitSha, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(WorkflowPath, expectedWorkflowPath, StringComparison.Ordinal) &&
            string.Equals(WorkflowRevision, expectedWorkflowRevision, StringComparison.OrdinalIgnoreCase) &&
            Verify(artifact, trustedKeys);
    }

    /// <summary>
    /// Verifies the manifest against independently obtained GitHub Actions run and
    /// artifact metadata. The caller must obtain these expected values from trusted
    /// GitHub API responses; values copied from the manifest are not independent evidence.
    /// </summary>
    public bool VerifyForExpectedRun(
        ReadOnlySpan<byte> artifact,
        ITrustedEvidenceKeyResolver trustedKeys,
        string expectedRepository,
        string expectedCommitSha,
        string expectedWorkflowPath,
        string expectedWorkflowRevision,
        long expectedRunId,
        int expectedRunAttempt,
        string expectedJobIdentity,
        string expectedArtifactName)
    {
        ArgumentNullException.ThrowIfNull(trustedKeys);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedRepository);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedCommitSha);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedWorkflowPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedWorkflowRevision);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedJobIdentity);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedArtifactName);
        if (expectedRunId <= 0 || expectedRunAttempt <= 0)
        {
            return false;
        }

        return RunId == expectedRunId &&
            RunAttempt == expectedRunAttempt &&
            string.Equals(JobIdentity, expectedJobIdentity, StringComparison.Ordinal) &&
            string.Equals(ArtifactName, expectedArtifactName, StringComparison.Ordinal) &&
            VerifyForExpectedProvenance(
                artifact, trustedKeys, expectedRepository, expectedCommitSha,
                expectedWorkflowPath, expectedWorkflowRevision);
    }

    /// <summary>
    /// Verifies using a verifier-controlled key resolver. The manifest's KeyId selects
    /// a pre-trusted key; no public key supplied by the manifest or artifact is trusted.
    /// </summary>
    public bool Verify(ReadOnlySpan<byte> artifact, ITrustedEvidenceKeyResolver trustedKeys)
    {
        ArgumentNullException.ThrowIfNull(trustedKeys);
        if (string.IsNullOrWhiteSpace(KeyId))
        {
            return false;
        }

        if (trustedKeys is ITrustedEvidenceKeyStatusResolver keyStatus && keyStatus.IsRevoked(KeyId))
        {
            return false;
        }

        using var trustedPublicKey = trustedKeys.ResolvePublicKey(KeyId);
        return trustedPublicKey is not null && Verify(artifact, trustedPublicKey);
    }

    private byte[] GetCanonicalPayload()
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true);

        writer.Write(SchemaVersion);
        WriteString(writer, Repository);
        WriteString(writer, CommitSha);
        WriteString(writer, WorkflowPath);
        WriteString(writer, WorkflowRevision);
        writer.Write(RunId);
        writer.Write(RunAttempt);
        WriteString(writer, JobIdentity);
        WriteString(writer, RunnerIdentity);
        WriteString(writer, ArtifactName);
        writer.Write(ArtifactLength);
        WriteString(writer, ArtifactSha256);
        writer.Write(CollectionStartedAtUtc.ToUniversalTime().Ticks);
        writer.Write(CollectionEndedAtUtc.ToUniversalTime().Ticks);
        WriteString(writer, KeyId);
        writer.Flush();
        return stream.ToArray();
    }

    private static void WriteString(BinaryWriter writer, string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        writer.Write(bytes.Length);
        writer.Write(bytes);
    }

    private static bool IsNistP256(ECDsa key)
    {
        try
        {
            const string nistP256Oid = "1.2.840.10045.3.1.7";
            var parameters = key.ExportParameters(includePrivateParameters: false);
            return key.KeySize == 256 && parameters.Curve.Oid.Value == nistP256Oid;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static bool IsCommitSha(string value) =>
        value.Length is 40 or 64 && value.All(Uri.IsHexDigit);

    private static bool IsSha256Hex(string? value) =>
        value is { Length: 64 } && value.All(Uri.IsHexDigit);

    private static void ValidateMetadata(
        string repository,
        string commitSha,
        string workflowPath,
        string workflowRevision,
        long runId,
        int runAttempt,
        string jobIdentity,
        string runnerIdentity,
        string artifactName,
        DateTimeOffset started,
        DateTimeOffset ended,
        string keyId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(repository);
        ArgumentException.ThrowIfNullOrWhiteSpace(commitSha);
        ArgumentException.ThrowIfNullOrWhiteSpace(workflowPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(workflowRevision);
        ArgumentException.ThrowIfNullOrWhiteSpace(jobIdentity);
        ArgumentException.ThrowIfNullOrWhiteSpace(runnerIdentity);
        ArgumentException.ThrowIfNullOrWhiteSpace(artifactName);
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        if (!IsCommitSha(commitSha) || !IsCommitSha(workflowRevision))
        {
            throw new ArgumentException("Commit and workflow revisions must be 40- or 64-character hexadecimal SHAs.");
        }

        if (runId <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(runId));
        }

        if (runAttempt <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(runAttempt));
        }

        if (ended < started)
        {
            throw new ArgumentException("Collection end must not precede collection start.");
        }
    }
}
