namespace WindowsTunController.Audit.Evidence;

/// <summary>
/// Verifier-owned monotonic registry-version state. Production implementations must
/// persist the value across restarts and implement TryAdvance as an atomic compare-and-swap.
/// A missing persisted value is represented by zero. Storage errors must fail closed.
/// </summary>
public interface ITrustedEvidenceRegistryVersionStore
{
    long ReadCurrentVersion();

    /// <summary>
    /// Atomically stores newVersion only when the current value equals expectedVersion
    /// and newVersion is greater. Returns false on a compare-and-swap conflict.
    /// </summary>
    bool TryAdvance(long expectedVersion, long newVersion);
}
