namespace WindowsTunController.Audit.Evidence;

/// <summary>
/// Adds anti-replay policy to signed-manifest verification. Expected run identity must
/// come from an independent control plane (for example, the GitHub Actions run API),
/// never from the manifest being verified.
/// </summary>
public static class SignedEvidenceManifestPolicy
{
    public static bool VerifyForExpectedRun(
        this SignedEvidenceManifest manifest,
        ReadOnlySpan<byte> artifact,
        ITrustedEvidenceKeyResolver trustedKeys,
        string expectedRepository,
        string expectedCommitSha,
        string expectedWorkflowPath,
        string expectedWorkflowRevision,
        long expectedRunId,
        int expectedRunAttempt)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(trustedKeys);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedRepository);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedCommitSha);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedWorkflowPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(expectedWorkflowRevision);

        if (expectedRunId <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(expectedRunId));
        }

        if (expectedRunAttempt <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(expectedRunAttempt));
        }

        // These values must be independently obtained by the verifier. A valid signature
        // only proves that the signer asserted them; it does not make them authoritative.
        return manifest.RunId == expectedRunId &&
            manifest.RunAttempt == expectedRunAttempt &&
            manifest.VerifyForExpectedProvenance(
                artifact,
                trustedKeys,
                expectedRepository,
                expectedCommitSha,
                expectedWorkflowPath,
                expectedWorkflowRevision);
    }
}
