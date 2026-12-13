namespace WindowsTunController.Audit.Evidence;

/// <summary>
/// Verifier-owned monotonic registry-version state. Production implementations must
/// persist the value across restarts and implement TryAdvance as an atomic compare-and-swap.
/// First-time state must be provisioned explicitly at zero; a missing or corrupt persisted\n/// value is an error and must fail closed. Storage errors must never reset the floor.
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
