using System.Security.Cryptography;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using WindowsTunController.Audit.Evidence;

namespace WindowsTunController.Audit.Tests;

[TestClass]
public sealed class TrustedEvidenceRegistryVersionStoreTests
{
    [TestMethod]
    public void VerifyAndLoad_advances_verifier_controlled_floor_atomically()
    {
        using var root = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var evidenceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var envelope = CreateRegistry(3, evidenceKey, root);
        var store = new TestVersionStore(2);

        var registry = envelope.VerifyAndLoad(root, store);

        using var resolvedKey = registry.ResolvePublicKey("evidence-key");
        Assert.IsNotNull(resolvedKey);
        Assert.AreEqual(3L, store.ReadCurrentVersion());
    }

    [TestMethod]
    public void VerifyAndLoad_rejects_replay_at_persisted_floor()
    {
        using var root = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var evidenceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var envelope = CreateRegistry(3, evidenceKey, root);
        var store = new TestVersionStore(3);

        Assert.ThrowsException<CryptographicException>(() => envelope.VerifyAndLoad(root, store));
        Assert.AreEqual(3L, store.ReadCurrentVersion());
    }

    [TestMethod]
    public void VerifyAndLoad_fails_closed_on_atomic_advance_conflict()
    {
        using var root = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var evidenceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var envelope = CreateRegistry(4, evidenceKey, root);
        var store = new TestVersionStore(2) { RejectNextAdvance = true };

        Assert.ThrowsException<CryptographicException>(() => envelope.VerifyAndLoad(root, store));
        Assert.AreEqual(2L, store.ReadCurrentVersion());
    }

    [TestMethod]
    public void VerifyAndLoad_does_not_advance_floor_when_signature_is_invalid()
    {
        using var root = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var evidenceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var envelope = CreateRegistry(5, evidenceKey, root) with { SignatureBase64 = Convert.ToBase64String(new byte[64]) };
        var store = new TestVersionStore(1);

        Assert.ThrowsException<CryptographicException>(() => envelope.VerifyAndLoad(root, store));
        Assert.AreEqual(1L, store.ReadCurrentVersion());
    }

    [TestMethod]
    public void Atomic_version_advance_accepts_only_one_concurrent_writer()
    {
        var store = new TestVersionStore(7);
        var accepted = 0;

        Parallel.For(0, 32, _ =>
        {
            if (store.TryAdvance(7, 8))
            {
                Interlocked.Increment(ref accepted);
            }
        });

        Assert.AreEqual(1, accepted);
        Assert.AreEqual(8L, store.ReadCurrentVersion());
    }

    [TestMethod]
    public void VerifyAndLoad_propagates_version_store_read_failure()
    {
        using var root = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var evidenceKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var envelope = CreateRegistry(2, evidenceKey, root);
        var store = new TestVersionStore(1) { ThrowOnRead = true };

        Assert.ThrowsException<IOException>(() => envelope.VerifyAndLoad(root, store));
    }

    [TestMethod]
    public void File_store_persists_version_across_instances_and_rejects_replay()
    {
        var directory = Path.Combine(Path.GetTempPath(), "trusted-version-store-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "version.state");
        try
        {
            FileTrustedEvidenceRegistryVersionStore.Provision(path, 4);
            var first = new FileTrustedEvidenceRegistryVersionStore(path);
            Assert.IsTrue(first.TryAdvance(4, 5));

            var restarted = new FileTrustedEvidenceRegistryVersionStore(path);
            Assert.AreEqual(5L, restarted.ReadCurrentVersion());
            Assert.IsFalse(restarted.TryAdvance(4, 6));
            Assert.AreEqual(5L, restarted.ReadCurrentVersion());
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [TestMethod]
    public void File_store_fails_closed_when_state_is_missing_or_malformed()
    {
        var directory = Path.Combine(Path.GetTempPath(), "trusted-version-store-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "version.state");
        try
        {
            var missing = new FileTrustedEvidenceRegistryVersionStore(path);
            Assert.ThrowsException<FileNotFoundException>(() => missing.ReadCurrentVersion());

            File.WriteAllText(path, "not-a-version\\n");
            Assert.ThrowsException<InvalidDataException>(() => missing.ReadCurrentVersion());
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [TestMethod]
    public void File_store_serializes_competing_instances_with_compare_and_swap()
    {
        var directory = Path.Combine(Path.GetTempPath(), "trusted-version-store-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "version.state");
        try
        {
            FileTrustedEvidenceRegistryVersionStore.Provision(path, 10);
            var stores = Enumerable.Range(0, 12)
                .Select(_ => new FileTrustedEvidenceRegistryVersionStore(path))
                .ToArray();
            var accepted = 0;

            Parallel.ForEach(stores, store =>
            {
                if (store.TryAdvance(10, 11))
                {
                    Interlocked.Increment(ref accepted);
                }
            });

            Assert.AreEqual(1, accepted);
            Assert.AreEqual(11L, new FileTrustedEvidenceRegistryVersionStore(path).ReadCurrentVersion());
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private static SignedTrustedEvidenceKeyRegistry CreateRegistry(
        long version, ECDsa evidenceKey, ECDsa root)
    {
        var spki = evidenceKey.ExportSubjectPublicKeyInfo();
        var publicKey = new TrustedEvidencePublicKey(
            "evidence-key",
            Convert.ToBase64String(spki),
            Convert.ToHexString(SHA256.HashData(spki)));
        return SignedTrustedEvidenceKeyRegistry.Create(
            version, new[] { publicKey }, Array.Empty<string>(), root);
    }

    private sealed class TestVersionStore(long initialVersion) : ITrustedEvidenceRegistryVersionStore
    {
        private readonly object _gate = new();
        private long _version = initialVersion;

        public bool RejectNextAdvance { get; set; }
        public bool ThrowOnRead { get; set; }

        public long ReadCurrentVersion()
        {
            if (ThrowOnRead)
            {
                throw new IOException("Simulated trusted-store read failure.");
            }

            lock (_gate)
            {
                return _version;
            }
        }

        public bool TryAdvance(long expectedVersion, long newVersion)
        {
            lock (_gate)
            {
                if (RejectNextAdvance)
                {
                    RejectNextAdvance = false;
                    return false;
                }

                if (_version != expectedVersion || newVersion <= expectedVersion)
                {
                    return false;
                }

                _version = newVersion;
                return true;
            }
        }
    }
}
